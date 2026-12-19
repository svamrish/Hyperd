from __future__ import annotations

import re
from typing import Any

import sqlglot
from sqlglot import exp

from hyperd.auth import UserContext
from hyperd.registry.models import ColumnConfig, DbObjectConfig, SourceConfig

_SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
_SQL_STRING_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")

# Matches CTE definitions: WITH [RECURSIVE] cte_name [(cols)] AS ( ... ), next_cte AS (
_CTE_NAME_RE = re.compile(
    r"(?:\bWITH(?:\s+RECURSIVE)?|,)\s*([\"`\[\w]+)\s*(?:\([^)]*\)\s*)?AS\s*\(",
    re.IGNORECASE,
)

# Matches table/view identifiers after FROM or JOIN (skipping subqueries starting with '(')
_FROM_JOIN_RE = re.compile(
    r"\b(?:FROM|JOIN)\s+(?!\()([\"`\[\]\w]+(?:\s*\.\s*[\"`\[\]\w]+)*)",
    re.IGNORECASE,
)

# Matches SELECT * or alias.* (but not COUNT(*))
_SELECT_STAR_RE = re.compile(
    r"(?:\bSELECT\s+(?:DISTINCT\s+)?\*(?!\s*\))|(?<!\()\.\s*\*)",
    re.IGNORECASE,
)

# Matches FROM inside SQL function expressions like EXTRACT(YEAR FROM expr),
# TRIM(BOTH 'x' FROM expr), SUBSTRING(expr FROM ...), OVERLAY(expr PLACING ... FROM ...),
# and IS [NOT] DISTINCT FROM expr (used by the regex fallback when AST parsing fails).
_FUNC_FROM_RE = re.compile(
    r"\b(?:EXTRACT|TRIM|SUBSTRING|OVERLAY)\s*\([^()]*?\bFROM\b[^()]*?\)"
    r"|\bIS\s+(?:NOT\s+)?DISTINCT\s+FROM\b",
    re.IGNORECASE,
)

_SQL_KEYWORDS = frozenset(
    {
        "select",
        "where",
        "group",
        "order",
        "having",
        "limit",
        "offset",
        "union",
        "intersect",
        "except",
        "lateral",
        "unnest",
        "generate_series",
        "values",
        "dual",
        "only",
        "current_date",
        "current_time",
        "current_timestamp",
        "localtime",
        "localtimestamp",
        "current_user",
        "session_user",
    }
)


def normalize_object_name(name: str) -> str:
    """Normalizes a SQL object identifier (strips identifier quotes and whitespace, lowercases)."""
    parts = [
        part.strip().strip('"`[]').lower()
        for part in name.split(".")
        if part.strip().strip('"`[]')
    ]
    return ".".join(parts)


def qualified_db_object_name(source: SourceConfig, obj: DbObjectConfig) -> str:
    schema = obj.schema_name or (source.db_schema.default_schema if source.db_schema else None)
    if schema and "." not in obj.name:
        return f"{schema}.{obj.name}"
    return obj.name


def get_effective_db_roles(source: SourceConfig) -> list[str]:
    if source.db_schema and source.db_schema.allowed_roles:
        return list(source.db_schema.allowed_roles)
    return list(source.allowed_roles)


def get_effective_object_roles(source: SourceConfig, obj: DbObjectConfig) -> list[str]:
    if obj.allowed_roles is not None and len(obj.allowed_roles) > 0:
        return list(obj.allowed_roles)
    return get_effective_db_roles(source)


def get_effective_column_roles(
    source: SourceConfig, obj: DbObjectConfig, col: ColumnConfig
) -> list[str]:
    if col.allowed_roles is not None and len(col.allowed_roles) > 0:
        return list(col.allowed_roles)
    return get_effective_object_roles(source, obj)


def can_user_access_db_object(
    source: SourceConfig, obj: DbObjectConfig, user: UserContext
) -> bool:
    roles = get_effective_object_roles(source, obj)
    if roles and not user.has_any_role(roles):
        return False
    # If the object defines columns, ensure the user can access at least one column
    if obj.columns:
        return any(can_user_access_column(source, obj, col, user) for col in obj.columns)
    return True


def can_user_access_column(
    source: SourceConfig, obj: DbObjectConfig, col: ColumnConfig, user: UserContext
) -> bool:
    roles = get_effective_column_roles(source, obj, col)
    if not roles:
        return True
    return user.has_any_role(roles)


def get_configured_object_names(source: SourceConfig) -> list[str]:
    """Returns all configured object names (from `db_schema.objects` or `allowed_objects`)."""
    if source.db_schema and source.db_schema.objects:
        return [qualified_db_object_name(source, obj) for obj in source.db_schema.objects]
    return list(source.allowed_objects)


def get_user_allowed_object_names(source: SourceConfig, user: UserContext) -> list[str]:
    """Returns object names permitted for `user`. Empty list means unrestricted (normal flow)."""
    if source.db_schema and source.db_schema.objects:
        return [
            qualified_db_object_name(source, obj)
            for obj in source.db_schema.objects
            if can_user_access_db_object(source, obj, user)
        ]
    return list(source.allowed_objects)


def has_object_restrictions(source: SourceConfig) -> bool:
    return bool(
        (source.db_schema and source.db_schema.objects) or source.allowed_objects
    )


def build_user_schema_from_db_config(
    source: SourceConfig, user: UserContext
) -> list[dict[str, Any]]:
    """Builds a per-user filtered schema representation directly from `source.db_schema`."""
    if not source.db_schema or not source.db_schema.objects:
        return []
    out: list[dict[str, Any]] = []
    for obj in source.db_schema.objects:
        if not can_user_access_db_object(source, obj, user):
            continue
        allowed_cols = [
            {
                "name": col.name,
                "type": col.type,
                **({"description": col.description} if col.description else {}),
            }
            for col in obj.columns
            if can_user_access_column(source, obj, col, user)
        ]
        schema_name = obj.schema_name or source.db_schema.default_schema
        entry: dict[str, Any] = {
            "name": obj.name,
            "type": obj.type,
            "columns": allowed_cols,
        }
        if schema_name:
            entry["schema"] = schema_name
        if obj.description:
            entry["description"] = obj.description
        out.append(entry)
    return out


def is_object_allowed(
    name: str,
    allowed_objects: list[str],
    schema: str | None = None,
) -> bool:
    """Returns True if `name` (optionally with `schema`) matches an entry in `allowed_objects`."""
    if not allowed_objects:
        return True

    norm_allowed = {normalize_object_name(a) for a in allowed_objects if a.strip()}
    if not norm_allowed:
        return True

    norm_name = normalize_object_name(name)
    if not norm_name:
        return False

    candidates = {norm_name}
    if "." in norm_name:
        short_name = norm_name.rsplit(".", 1)[-1]
        candidates.add(short_name)
    elif schema:
        norm_schema = normalize_object_name(schema)
        if norm_schema:
            candidates.add(f"{norm_schema}.{norm_name}")

    for entry in norm_allowed:
        if entry in candidates:
            return True
        if "." in entry and "." not in norm_name and not schema:
            if entry.rsplit(".", 1)[-1] == norm_name:
                return True

    return False


def _match_db_object(source: SourceConfig, ref_name: str) -> DbObjectConfig | None:
    if not source.db_schema or not source.db_schema.objects:
        return None
    norm_ref = normalize_object_name(ref_name)
    for obj in source.db_schema.objects:
        qname = normalize_object_name(qualified_db_object_name(source, obj))
        short = normalize_object_name(obj.name)
        if norm_ref == qname or norm_ref == short:
            return obj
        if "." in norm_ref and norm_ref.rsplit(".", 1)[-1] == short and not obj.schema_name:
            return obj
    return None


def _extract_row_object_identity(row: dict[str, Any]) -> tuple[str | None, str | None]:
    """Extracts `(object_name, schema_name)` from a schema/discovery row dict."""
    name = (
        row.get("name")
        or row.get("table_name")
        or row.get("object_name")
        or row.get("table")
        or row.get("relation")
    )
    schema = row.get("schema") or row.get("table_schema") or row.get("schema_name")
    return (
        str(name).strip() if isinstance(name, str) and name.strip() else None,
        str(schema).strip() if isinstance(schema, str) and schema.strip() else None,
    )


def filter_schema_objects(
    rows: list[dict[str, Any]],
    allowed_objects: list[str],
    *,
    strict: bool = False,
) -> list[dict[str, Any]]:
    """Filters schema/discovery rows to only objects permitted by `allowed_objects`."""
    if not allowed_objects:
        return [] if strict else rows
    filtered: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        obj_name, schema_name = _extract_row_object_identity(row)
        if obj_name and is_object_allowed(obj_name, allowed_objects, schema=schema_name):
            filtered.append(row)
    return filtered


def _strip_sql_noise(sql: str) -> str:
    cleaned = _SQL_BLOCK_COMMENT_RE.sub(" ", sql)
    cleaned = _SQL_LINE_COMMENT_RE.sub(" ", cleaned)
    return _SQL_STRING_LITERAL_RE.sub("''", cleaned)


def _extract_sql_referenced_objects_ast(sql: str) -> list[str] | None:
    """Extracts referenced table/view names using sqlglot AST parsing.

    Returns None when the statement cannot be cleanly parsed (or degrades to an
    unparsed Command node), allowing callers to fall back to regex extraction.
    """
    statements: list[exp.Expression] | None = None
    for dialect in ("postgres", None, "tsql", "mysql"):
        try:
            parsed = sqlglot.parse(sql, read=dialect)
        except sqlglot.errors.ParseError:
            continue
        non_empty = [stmt for stmt in parsed if stmt is not None]
        if non_empty and not any(isinstance(stmt, exp.Command) for stmt in non_empty):
            statements = non_empty
            break

    if statements is None:
        return None

    referenced: list[str] = []
    seen: set[str] = set()
    for stmt in statements:
        cte_names = {
            normalize_object_name(cte.alias_or_name)
            for cte in stmt.find_all(exp.CTE)
            if cte.alias_or_name
        }
        for table in stmt.find_all(exp.Table):
            # Skip table-valued functions (e.g., generate_series(...), jsonb_array_elements(...))
            if isinstance(table.this, exp.Func):
                continue
            parts = [part for part in (table.catalog, table.db, table.name) if part]
            if not parts:
                continue
            norm = normalize_object_name(".".join(parts))
            if not norm or norm in _SQL_KEYWORDS or norm in cte_names:
                continue
            if norm not in seen:
                seen.add(norm)
                referenced.append(norm)
    return referenced


def extract_sql_referenced_objects(sql: str) -> list[str]:
    """Extracts table/view identifiers referenced in FROM/JOIN clauses, excluding CTEs."""
    ast_objects = _extract_sql_referenced_objects_ast(sql)
    if ast_objects is not None:
        return ast_objects

    cleaned = _strip_sql_noise(sql)
    cleaned_for_from = _FUNC_FROM_RE.sub(" ", cleaned)

    cte_names = {
        normalize_object_name(m.group(1))
        for m in _CTE_NAME_RE.finditer(cleaned)
    }

    referenced: list[str] = []
    seen: set[str] = set()
    for match in _FROM_JOIN_RE.finditer(cleaned_for_from):
        raw_ident = match.group(1)
        norm = normalize_object_name(raw_ident)
        if not norm or norm in _SQL_KEYWORDS or norm in cte_names:
            continue
        if norm not in seen:
            seen.add(norm)
            referenced.append(norm)
    return referenced


def validate_sql_allowed_objects(
    sql: str,
    allowed_objects: list[str],
    source_id: str,
) -> None:
    """Raises PermissionError if `sql` references any DB object outside `allowed_objects`."""
    if not allowed_objects:
        return
    referenced = extract_sql_referenced_objects(sql)
    disallowed = [
        obj for obj in referenced if not is_object_allowed(obj, allowed_objects)
    ]
    if disallowed:
        raise PermissionError(
            f"Query references disallowed database object(s) for source '{source_id}': "
            f"{', '.join(disallowed)}. Allowed objects: {', '.join(allowed_objects)}"
        )


def validate_sql_for_user(sql: str, source: SourceConfig, user: UserContext) -> None:
    """Enforces DB-object and column-level RBAC on `sql` for `user`."""
    if not has_object_restrictions(source):
        return

    allowed_objects = get_user_allowed_object_names(source, user)
    referenced = extract_sql_referenced_objects(sql)
    if not allowed_objects:
        if referenced:
            raise PermissionError(
                f"User '{user.user_id}' has no permitted database objects on source '{source.id}'."
            )
        return

    validate_sql_allowed_objects(sql, allowed_objects, source.id)

    if not source.db_schema or not source.db_schema.objects:
        return

    cleaned_sql = _strip_sql_noise(sql)
    for ref in referenced:
        obj = _match_db_object(source, ref)
        if not obj or not obj.columns:
            continue
        disallowed_cols = [
            col.name
            for col in obj.columns
            if not can_user_access_column(source, obj, col, user)
        ]
        if not disallowed_cols:
            continue

        if _SELECT_STAR_RE.search(cleaned_sql):
            raise PermissionError(
                f"SELECT * is not permitted on '{obj.name}' for user '{user.user_id}' "
                f"because restricted column(s) exist. Select only permitted columns explicitly."
            )

        for col_name in disallowed_cols:
            col_re = re.compile(rf"\b{re.escape(col_name)}\b", re.IGNORECASE)
            if col_re.search(cleaned_sql):
                raise PermissionError(
                    f"User '{user.user_id}' is not authorized to query column "
                    f"'{obj.name}.{col_name}' on source '{source.id}'."
                )


def filter_rows_for_user(
    rows: list[dict[str, Any]],
    sql: str,
    source: SourceConfig,
    user: UserContext,
) -> list[dict[str, Any]]:
    """Defense-in-depth: strips any disallowed columns from SQL result rows."""
    if not rows or not source.db_schema or not source.db_schema.objects:
        return rows
    disallowed_lower: set[str] = set()
    for ref in extract_sql_referenced_objects(sql):
        obj = _match_db_object(source, ref)
        if not obj or not obj.columns:
            continue
        for col in obj.columns:
            if not can_user_access_column(source, obj, col, user):
                disallowed_lower.add(col.name.lower())
    if not disallowed_lower:
        return rows
    return [
        {k: v for k, v in row.items() if k.lower() not in disallowed_lower}
        for row in rows
    ]
