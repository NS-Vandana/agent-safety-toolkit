import re
from typing import Any, Dict, Optional

DESTRUCTIVE_SQL = re.compile(
    r"\b(DROP\s+(TABLE|DATABASE|SCHEMA|INDEX)|TRUNCATE\s+TABLE|ALTER\s+TABLE\s+\w+\s+DROP|GRANT\s+ALL|SHUTDOWN)\b",
    re.IGNORECASE,
)
UNBOUNDED_MUTATION = re.compile(r"\b(DELETE\s+FROM|UPDATE)\s+[`\"\w.]+\s*(;|$)", re.IGNORECASE)


def check_sql_safety(serialized_input: str) -> Optional[str]:
    match = DESTRUCTIVE_SQL.search(serialized_input)
    if match:
        return f"SQL-Shield blocked destructive DDL/DCL statement: '{match.group(0)}'"
    unbounded = UNBOUNDED_MUTATION.search(serialized_input)
    if unbounded:
        return f"SQL-Shield blocked mutation without WHERE clause: '{unbounded.group(0).strip()}'"
    return None