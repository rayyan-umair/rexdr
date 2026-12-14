"""
rexdr - AI Gateway
guard.py - Read-only SQL guard and citation checking

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : The two places AI output is never trusted. Generated SQL must be
          a single SELECT over the snapshot tables only - no file or network
          table functions, no DDL, no pragmas - and it runs in an in-memory
          DuckDB with external access disabled, so even a guard bypass can
          read nothing outside the snapshot. Compliance statements must cite
          ids that exist in the evidence the model was given; uncited or
          mis-cited claims are removed and reported, never shown as fact.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"AI proposes. People decide. Evidence settles it."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import re
from typing import Any

# -- Third Party -------------------------------------------------------------
import sqlglot
from sqlglot import exp

# ============================================================================

WRITE_NODES = tuple(getattr(exp, n) for n in ("Insert", "Update", "Delete", "Create", "Drop", "Alter", "Command",
                                              "Copy", "Pragma", "Attach", "Detach", "Set", "Use", "Merge")
                    if hasattr(exp, n))
READ_ROOTS = tuple(getattr(exp, n) for n in ("Select", "Union", "SetOperation", "Subquery") if hasattr(exp, n))
BLOCKED_FUNCTION_PREFIXES = ("read_", "parquet_", "glob", "sniff_", "http", "s3", "iceberg", "delta_", "query",
                             "getenv", "current_setting", "pragma", "duckdb_", "sqlite_", "postgres_", "mysql_")


class UnsafeQuery(ValueError):
    pass


def check_sql(sql: str, allowed_tables: set[str], max_rows: int = 500) -> str:
    """Validate generated SQL and return it with a row limit applied."""
    sql = sql.strip().strip(";").strip()
    sql = re.sub(r"^```(?:sql)?|```$", "", sql, flags=re.IGNORECASE | re.MULTILINE).strip()
    try:
        statements = sqlglot.parse(sql, read="duckdb")
    except sqlglot.errors.ParseError as e:
        raise UnsafeQuery(f"Could not parse the generated query: {e}") from e
    if len(statements) != 1 or statements[0] is None:
        raise UnsafeQuery("Exactly one statement is allowed.")
    tree = statements[0]
    if not isinstance(tree, READ_ROOTS):
        raise UnsafeQuery("Only SELECT queries are allowed.")
    for node in tree.walk():
        if isinstance(node, WRITE_NODES):
            raise UnsafeQuery("Only read-only queries are allowed.")
    ctes = {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)}
    for table in tree.find_all(exp.Table):
        name = table.name.lower()
        if isinstance(table.this, exp.Func) or not name:
            raise UnsafeQuery("Table functions are not allowed.")
        if name not in allowed_tables and name not in ctes:
            raise UnsafeQuery(f"Unknown table '{table.name}'. Allowed: {', '.join(sorted(allowed_tables))}.")
    for func in tree.find_all(exp.Func):
        fname = (func.sql_name() if not isinstance(func, exp.Anonymous) else func.name).lower()
        if fname.startswith(BLOCKED_FUNCTION_PREFIXES):
            raise UnsafeQuery(f"Function '{fname}' is not allowed.")
    if isinstance(tree, exp.Select) and not tree.args.get("limit"):
        tree = tree.limit(max_rows)
    return tree.sql(dialect="duckdb")


def validate_citations(findings: list[dict], known_ids: set[str]) -> tuple[list[dict], list[dict]]:
    """
    Keep findings whose every citation exists in the supplied evidence; return
    (kept, rejected). A finding with no citations at all is rejected - the
    platform never presents an unsupported compliance statement.
    """
    kept, rejected = [], []
    for f in findings:
        cites = [str(c) for c in (f.get("citations") or [])]
        missing = [c for c in cites if c not in known_ids]
        if cites and not missing:
            kept.append(f)
        else:
            rejected.append(f | {"rejected_because": "no citations" if not cites else f"unknown ids {missing}"})
    return kept, rejected


def extract_json(text: str) -> Any:
    """Pull the first JSON object or array out of a model response."""
    import json
    match = re.search(r"(\{.*\}|\[.*\])", text or "", re.DOTALL)
    if not match:
        raise ValueError("The model did not return JSON.")
    return json.loads(match.group(1))
