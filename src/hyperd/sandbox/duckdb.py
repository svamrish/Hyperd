from __future__ import annotations

from dataclasses import dataclass
import io
import logging
from pathlib import Path
import re
import threading
from types import TracebackType
from typing import Any

import duckdb
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pa_csv
import pyarrow.json as pa_json
import pyarrow.parquet as pa_parquet
import sqlglot
from sqlglot import exp

from hyperd.auth import UserContext
from hyperd.registry.models import TablePolicy

logger = logging.getLogger(__name__)

_INT_STR_PATTERN = r"^-?(?:0|[1-9]\d*)$"
_FLOAT_STR_PATTERN = r"^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$"
_INT_STR_RE = re.compile(_INT_STR_PATTERN)
_FLOAT_STR_RE = re.compile(_FLOAT_STR_PATTERN)


@dataclass(frozen=True)
class SandboxConfig:
    """Resource and policy settings for an isolated `DuckDBSandbox` instance."""

    query_timeout_sec: float = 5.0
    threads: int = 2
    memory_limit: str = "512MB"
    redaction_value: str = "***REDACTED***"


_FORBIDDEN_TABLE_FUNC_TYPES = tuple(
    cls
    for cls in (
        getattr(exp, "ReadCSV", None),
        getattr(exp, "ReadParquet", None),
    )
    if cls is not None
)

_FORBIDDEN_FUNC_PREFIXES = (
    "read_",
    "parquet_",
    "iceberg_",
    "sqlite_",
    "postgres_",
)


def _escape_sql_string(value: str) -> str:
    return exp.Literal.string(value).sql(dialect="duckdb")


def _coerce_numeric_string_columns_arrow(table: pa.Table) -> pa.Table:
    """Vectorized C++/Arrow coercion of string-encoded numeric columns to int64/float64.

    Avoids row-wise Python dict scanning and copying while preserving IDs with
    leading zeros (e.g. '007') and mixed/non-numeric strings.
    """
    if table.num_rows == 0 or table.num_columns == 0:
        return table

    new_columns: list[pa.ChunkedArray] = []
    changed = False

    for idx, field in enumerate(table.schema):
        col = table.column(idx)
        if not (pa.types.is_string(field.type) or pa.types.is_large_string(field.type)):
            new_columns.append(col)
            continue

        non_null_count = col.length() - col.null_count
        if non_null_count == 0:
            new_columns.append(col)
            continue

        trimmed = pc.utf8_trim_whitespace(col)

        is_int = pc.match_substring_regex(trimmed, _INT_STR_PATTERN)
        if pc.all(is_int, skip_nulls=True).as_py() is True:
            try:
                new_columns.append(pc.cast(trimmed, pa.int64()))
                changed = True
                continue
            except (pa.ArrowInvalid, pa.ArrowNotImplementedError):
                pass

        is_float = pc.match_substring_regex(trimmed, _FLOAT_STR_PATTERN)
        if pc.all(is_float, skip_nulls=True).as_py() is True:
            try:
                new_columns.append(pc.cast(trimmed, pa.float64()))
                changed = True
                continue
            except (pa.ArrowInvalid, pa.ArrowNotImplementedError):
                pass

        new_columns.append(col)

    if not changed:
        return table
    return pa.Table.from_arrays(new_columns, names=table.column_names)


def _rows_to_arrow_mixed_fallback(rows: list[dict[str, Any]]) -> pa.Table:
    """Fallback builder when a column mixes Python numeric and string values across rows."""
    all_keys: list[str] = []
    seen_keys: set[str] = set()
    for row in rows:
        for k in row.keys():
            if k not in seen_keys:
                seen_keys.add(k)
                all_keys.append(k)

    arrays: list[pa.Array] = []
    for col in all_keys:
        values = [row.get(col) for row in rows]
        try:
            arrays.append(pa.array(values))
        except (pa.ArrowInvalid, pa.ArrowTypeError):
            # Coerce mixed column to string; _coerce_numeric_string_columns_arrow will
            # promote to int64/float64 if every non-null value is numeric.
            arrays.append(
                pa.array([None if v is None else str(v) for v in values], type=pa.string())
            )
    return pa.Table.from_arrays(arrays, names=all_keys)


def _to_arrow_table(
    data: list[dict[str, Any]] | dict[str, list[Any]] | pa.Table | Path | bytes | bytearray,
) -> pa.Table | None:
    """Convert supported dataset inputs into a columnar PyArrow Table."""
    if isinstance(data, pa.Table):
        return None if data.num_rows == 0 else _coerce_numeric_string_columns_arrow(data)

    if isinstance(data, Path):
        suffix = data.suffix.lower()
        if suffix == ".parquet":
            tbl = pa_parquet.read_table(data)
        elif suffix == ".csv":
            tbl = pa_csv.read_csv(data)
        elif suffix in (".json", ".ndjson", ".jsonl"):
            tbl = pa_json.read_json(data)
        else:
            raise ValueError(f"Unsupported dataset file format: {data.suffix}")
        return None if tbl.num_rows == 0 else _coerce_numeric_string_columns_arrow(tbl)

    if isinstance(data, (bytes, bytearray)):
        if not data.strip():
            return None
        tbl = pa_json.read_json(io.BytesIO(data))
        return None if tbl.num_rows == 0 else _coerce_numeric_string_columns_arrow(tbl)

    if isinstance(data, dict):
        if not data or all(len(v) == 0 for v in data.values()):
            return None
        tbl = pa.table(data)
        return _coerce_numeric_string_columns_arrow(tbl)

    # list[dict[str, Any]]
    if not data:
        return None
    try:
        tbl = pa.Table.from_pylist(data)
    except (pa.ArrowInvalid, pa.ArrowTypeError):
        tbl = _rows_to_arrow_mixed_fallback(data)
    return _coerce_numeric_string_columns_arrow(tbl)


class DuckDBSandbox:
    """Isolated per-request DuckDB execution sandbox with row/column security policies."""

    def __init__(
        self,
        user: UserContext,
        query_timeout_sec: float = 5.0,
        *,
        config: SandboxConfig | None = None,
    ) -> None:
        self.user = user
        self._config = (
            config
            if config is not None
            else SandboxConfig(query_timeout_sec=query_timeout_sec)
        )
        self.query_timeout_sec = self._config.query_timeout_sec
        self.con = duckdb.connect(
            ":memory:",
            config={
                "enable_external_access": False,
                "threads": self._config.threads,
                "memory_limit": self._config.memory_limit,
            },
        )
        self._scoped_tables: set[str] = set()
        self._arrow_tables: dict[str, pa.Table] = {}
        self._lock = threading.Lock()

    def __enter__(self) -> DuckDBSandbox:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        for reg_name in list(self._arrow_tables):
            try:
                self.con.unregister(reg_name)
            except Exception:
                pass
        self._arrow_tables.clear()
        self.con.close()

    def load_and_scope_dataset(
        self,
        logical_name: str,
        rows: list[dict[str, Any]] | dict[str, list[Any]] | pa.Table | Path | bytes | bytearray,
        policy: TablePolicy | None = None,
    ) -> str:
        scoped_view = f"scoped_{logical_name}"
        arrow_tbl = _to_arrow_table(rows)

        if arrow_tbl is None or arrow_tbl.num_rows == 0:
            raw_table = f"raw_{logical_name}"
            self.con.execute(f"CREATE TEMP TABLE {raw_table} (empty_stub INTEGER);")
            self.con.execute(
                f"CREATE TEMP VIEW {scoped_view} AS SELECT * FROM {raw_table} WHERE 1=0;"
            )
            self._scoped_tables.add(scoped_view)
            return scoped_view

        arrow_name = f"_arrow_{logical_name}"
        self._arrow_tables[arrow_name] = arrow_tbl
        self.con.register(arrow_name, arrow_tbl)

        columns = arrow_tbl.column_names
        masked_cols = self._resolve_masked_columns(policy)
        redaction_sql = _escape_sql_string(self._config.redaction_value)

        select_exprs = []
        for col in columns:
            if col in masked_cols:
                select_exprs.append(f'{redaction_sql} AS "{col}"')
            else:
                select_exprs.append(f'"{col}"')

        where_clause = "1=1"
        if policy and policy.row_filter_column and policy.row_filter_claim:
            if policy.row_filter_column in columns:
                claim_val = self.user.get_claim(policy.row_filter_claim)
                if claim_val is None:
                    where_clause = "1=0"
                else:
                    col_type = arrow_tbl.schema.field(policy.row_filter_column).type
                    col_ref = f'"{policy.row_filter_column}"'
                    literal_sql = _escape_sql_string(str(claim_val))
                    if pa.types.is_string(col_type) or pa.types.is_large_string(col_type):
                        where_clause = f"{col_ref} = {literal_sql}"
                    else:
                        where_clause = f"CAST({col_ref} AS VARCHAR) = {literal_sql}"

        view_sql = (
            f"CREATE TEMP VIEW {scoped_view} AS "
            f"SELECT {', '.join(select_exprs)} FROM {arrow_name} WHERE {where_clause};"
        )
        self.con.execute(view_sql)
        self._scoped_tables.add(scoped_view)
        logger.info(
            "[sandbox] zero-copy Arrow view dataset=%s -> %s (%d rows, masked=%s)",
            logical_name,
            scoped_view,
            arrow_tbl.num_rows,
            sorted(masked_cols),
        )
        return scoped_view

    def _resolve_masked_columns(self, policy: TablePolicy | None) -> set[str]:
        if not policy or not policy.masked_columns:
            return set()
        # Most permissive role wins if user holds multiple roles
        role_masks = [
            set(policy.masked_columns.get(role, [])) for role in self.user.roles
        ]
        if not role_masks:
            return set()
        return set.intersection(*role_masks)

    def rewrite_and_validate_sql(self, sql: str) -> str:
        parsed = sqlglot.parse_one(sql, read="duckdb")

        # Block DDL/DML and file-reading functions
        forbidden_nodes = (
            exp.Command,
            exp.Copy,
            exp.Attach,
            exp.Drop,
            exp.Insert,
            exp.Update,
            exp.Delete,
        )
        if any(parsed.find(node) for node in forbidden_nodes):
            raise ValueError("Forbidden SQL operation detected.")

        for func in parsed.find_all(*_FORBIDDEN_TABLE_FUNC_TYPES):
            func_name = (
                func.sql_name().lower()
                if hasattr(func, "sql_name") and func.sql_name()
                else type(func).__name__.lower()
            )
            raise ValueError(f"External table function forbidden: {func_name}")

        for func in parsed.find_all(exp.Anonymous):
            name = func.name.lower() if hasattr(func, "name") else ""
            if name.startswith(_FORBIDDEN_FUNC_PREFIXES):
                raise ValueError(f"External table function forbidden: {name}")

        # Collect CTE names defined in the query so references to them aren't treated as external tables
        cte_names = {
            cte.alias_or_name.lower()
            for cte in parsed.find_all(exp.CTE)
            if cte.alias_or_name
        }

        # Rewrite logical table names to scoped_* views and reject unauthorized table references
        for table in parsed.find_all(exp.Table):
            t_name = table.name
            if not table.db and not table.catalog and t_name.lower() in cte_names:
                continue
            candidate = t_name if t_name.startswith("scoped_") else f"scoped_{t_name}"
            if candidate not in self._scoped_tables:
                raise PermissionError(f"Access denied or unknown dataset: {t_name}")
            table.set("this", exp.Identifier(this=candidate, quoted=False))

        return parsed.sql(dialect="duckdb")

    def execute_timed_arrow(self, sql: str) -> pa.Table:
        """Execute validated SQL and return a zero-copy PyArrow Table (no Python dict boxing)."""
        safe_sql = self.rewrite_and_validate_sql(sql)
        logger.info("[sandbox] executing DuckDB SQL (Arrow): %s", safe_sql)
        with self._lock:
            timer = threading.Timer(self.query_timeout_sec, self.con.interrupt)
            timer.start()
            try:
                tbl = self.con.sql(safe_sql).to_arrow_table()
                logger.info(
                    "[sandbox] DuckDB Arrow query returned %d row(s)", tbl.num_rows
                )
                return tbl
            finally:
                timer.cancel()

    def execute_timed_query(self, sql: str) -> list[dict[str, Any]]:
        safe_sql = self.rewrite_and_validate_sql(sql)
        logger.info("[sandbox] executing DuckDB SQL: %s", safe_sql)
        with self._lock:
            timer = threading.Timer(self.query_timeout_sec, self.con.interrupt)
            timer.start()
            try:
                rel = self.con.execute(safe_sql)
                cols = [desc[0] for desc in rel.description]
                rows = [dict(zip(cols, row)) for row in rel.fetchall()]
                logger.info("[sandbox] DuckDB query returned %d row(s)", len(rows))
                return rows
            finally:
                timer.cancel()
