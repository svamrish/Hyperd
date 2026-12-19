from __future__ import annotations

import asyncio

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from hyperd.auth import UserContext
from hyperd.registry import TablePolicy
from hyperd.sandbox import DuckDBSandbox, SandboxConfig


def _user(
    *roles: str,
    user_id: str = "u1",
    tenant_id: str = "t1",
    attributes: dict[str, str] | None = None,
) -> UserContext:
    return UserContext(
        user_id=user_id,
        tenant_id=tenant_id,
        roles=roles or ("admin",),
        attributes=attributes or {},
    )


def test_sandbox_vectorized_arrow_coercion_preserves_leading_zeros_and_casts_numerics() -> None:
    with DuckDBSandbox(user=_user()) as sandbox:
        rows = [
            {"id": "007", "year": "2020", "score": "8.5", "mixed": "10", "label": "A"},
            {"id": "008", "year": " 2021 ", "score": "9.0", "mixed": "n/a", "label": "B"},
            {"id": "009", "year": None, "score": "7", "mixed": None, "label": "C"},
        ]
        scoped = sandbox.load_and_scope_dataset("metrics", rows)
        schema = {
            r[0]: r[1]
            for r in sandbox.con.execute(f"DESCRIBE {scoped};").fetchall()
        }
        assert schema["id"] == "VARCHAR"  # leading zeros preserved
        assert schema["year"] == "BIGINT"  # coerced to int64
        assert schema["score"] == "DOUBLE"  # coerced to float64
        assert schema["mixed"] == "VARCHAR"  # non-numeric kept as string
        assert schema["label"] == "VARCHAR"

        result = sandbox.execute_timed_query(
            "SELECT SUM(year) AS sum_y, AVG(score) AS avg_s FROM metrics"
        )
        assert result[0]["sum_y"] == 4041
        assert abs(result[0]["avg_s"] - 8.1666666667) < 1e-6


def test_sandbox_direct_arrow_columnar_bytes_and_parquet_ingestion(tmp_path) -> None:
    with DuckDBSandbox(user=_user()) as sandbox:
        # 1. Direct PyArrow Table
        tbl = pa.table({"k": ["x", "y"], "v": ["10", "20"]})
        sandbox.load_and_scope_dataset("from_arrow", tbl)
        assert sandbox.execute_timed_query("SELECT SUM(v) AS s FROM from_arrow") == [{"s": 30}]

        # 2. Columnar dict
        sandbox.load_and_scope_dataset("from_cols", {"k": ["a", "b"], "v": ["1.5", "2.5"]})
        assert sandbox.execute_timed_query("SELECT SUM(v) AS s FROM from_cols") == [{"s": 4.0}]

        # 3. NDJSON bytes (no Python row dicts)
        ndjson = b'{"k":"m","v":"100"}\n{"k":"n","v":"250"}\n'
        sandbox.load_and_scope_dataset("from_bytes", ndjson)
        assert sandbox.execute_timed_query("SELECT SUM(v) AS s FROM from_bytes") == [{"s": 350}]

        # 4. Parquet file via PyArrow while DuckDB enable_external_access remains False
        pq_path = tmp_path / "sample.parquet"
        pq.write_table(pa.table({"cat": ["A", "B"], "qty": [3, 7]}), pq_path)
        sandbox.load_and_scope_dataset("from_pq", pq_path)
        arrow_out = sandbox.execute_timed_arrow("SELECT cat, qty FROM from_pq ORDER BY cat")
        assert isinstance(arrow_out, pa.Table)
        assert arrow_out.num_rows == 2


def test_sandbox_row_level_security_by_tenant_attribute_and_missing_claim() -> None:
    rows = [
        {"tenant_id": "t1", "region": "APAC", "amount": 100},
        {"tenant_id": "t1", "region": "EMEA", "amount": 200},
        {"tenant_id": "t2", "region": "APAC", "amount": 300},
    ]

    # Filter by tenant_id
    tenant_policy = TablePolicy(row_filter_column="tenant_id", row_filter_claim="tenant_id")
    with DuckDBSandbox(user=_user(tenant_id="t1")) as sandbox:
        sandbox.load_and_scope_dataset("orders", rows, policy=tenant_policy)
        result = sandbox.execute_timed_query("SELECT amount FROM orders ORDER BY amount")
        assert result == [{"amount": 100}, {"amount": 200}]

    # Filter by custom attribute claim
    region_policy = TablePolicy(row_filter_column="region", row_filter_claim="region")
    with DuckDBSandbox(user=_user(attributes={"region": "EMEA"})) as sandbox:
        sandbox.load_and_scope_dataset("orders", rows, policy=region_policy)
        result = sandbox.execute_timed_query("SELECT amount FROM orders")
        assert result == [{"amount": 200}]

    # Missing claim fails closed (WHERE 1=0)
    with DuckDBSandbox(user=_user(attributes={})) as sandbox:
        sandbox.load_and_scope_dataset("orders", rows, policy=region_policy)
        assert sandbox.execute_timed_query("SELECT amount FROM orders") == []


def test_sandbox_column_masking_multi_role_and_custom_redaction() -> None:
    rows = [{"id": 1, "account": "ACCT-1234", "tax_id": "999-99"}]
    policy = TablePolicy(
        masked_columns={
            "viewer": ["account", "tax_id"],
            "finance_analyst": ["tax_id"],
            "admin": [],
        }
    )

    # Single restricted role
    with DuckDBSandbox(user=_user("viewer")) as sandbox:
        sandbox.load_and_scope_dataset("accounts", rows, policy=policy)
        assert sandbox.execute_timed_query("SELECT * FROM accounts") == [
            {"id": 1, "account": "***REDACTED***", "tax_id": "***REDACTED***"}
        ]

    # Multi-role: most permissive intersection wins (only tax_id masked)
    with DuckDBSandbox(user=_user("viewer", "finance_analyst")) as sandbox:
        sandbox.load_and_scope_dataset("accounts", rows, policy=policy)
        assert sandbox.execute_timed_query("SELECT * FROM accounts") == [
            {"id": 1, "account": "ACCT-1234", "tax_id": "***REDACTED***"}
        ]

    # Custom redaction marker containing single quote is properly SQL-escaped
    cfg = SandboxConfig(redaction_value="N/A'MASKED")
    with DuckDBSandbox(user=_user("viewer"), config=cfg) as sandbox:
        sandbox.load_and_scope_dataset("accounts", rows, policy=policy)
        assert sandbox.execute_timed_query("SELECT account FROM accounts") == [
            {"account": "N/A'MASKED"}
        ]


@pytest.mark.parametrize(
    "sql",
    [
        "DROP TABLE metrics",
        "COPY metrics TO '/tmp/out.csv'",
        "ATTACH 'other.db' AS other",
        "INSERT INTO metrics VALUES (1)",
        "UPDATE metrics SET v = 2",
        "DELETE FROM metrics",
    ],
)
def test_sandbox_blocks_forbidden_ddl_and_dml(sql: str) -> None:
    with DuckDBSandbox(user=_user()) as sandbox:
        sandbox.load_and_scope_dataset("metrics", [{"v": 1}])
        with pytest.raises(ValueError, match="Forbidden SQL operation"):
            sandbox.rewrite_and_validate_sql(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM read_csv('secret.csv')",
        "SELECT * FROM read_parquet('secret.parquet')",
        "SELECT * FROM sqlite_scan('secret.db', 'users')",
    ],
)
def test_sandbox_blocks_external_table_functions(sql: str) -> None:
    with DuckDBSandbox(user=_user()) as sandbox:
        with pytest.raises(ValueError, match="External table function forbidden"):
            sandbox.rewrite_and_validate_sql(sql)


def test_sandbox_allows_ctes_and_rejects_unknown_datasets() -> None:
    with DuckDBSandbox(user=_user()) as sandbox:
        sandbox.load_and_scope_dataset("sales", [{"region": "US", "amount": 50}])
        result = sandbox.execute_timed_query(
            "WITH cte AS (SELECT region, amount FROM sales) SELECT region, amount FROM cte"
        )
        assert result == [{"region": "US", "amount": 50}]

        with pytest.raises(PermissionError, match="secret_table"):
            sandbox.execute_timed_query("SELECT * FROM secret_table")


@pytest.mark.asyncio
async def test_sandbox_supports_concurrent_timed_queries() -> None:
    with DuckDBSandbox(user=_user()) as sb:
        sb.load_and_scope_dataset(
            "ott",
            [
                {"type": "Movie", "cnt": 120},
                {"type": "TV Show", "cnt": 80},
            ],
        )
        res1, res2, res3 = await asyncio.gather(
            asyncio.to_thread(
                sb.execute_timed_query,
                "SELECT type, cnt FROM ott ORDER BY type",
            ),
            asyncio.to_thread(
                sb.execute_timed_query,
                "SELECT SUM(cnt)::BIGINT AS total FROM ott",
            ),
            asyncio.to_thread(
                sb.execute_timed_arrow,
                "SELECT * FROM ott",
            ),
        )
        assert len(res1) == 2
        assert res2 == [{"total": 200}]
        assert res3.num_rows == 2
