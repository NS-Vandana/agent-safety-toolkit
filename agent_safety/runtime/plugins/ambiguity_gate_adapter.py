import re
from typing import Optional

PLACEHOLDER_PATTERNS = [
    re.compile(r"<[A-Z_]{3,}>"),
    re.compile(r"\{\{\s*[a-zA-Z0-9_]+\s*\}\}"),
    re.compile(r"\b(TODO|TBD|FIXME|REPLACE_ME)\b"),
]


def check_ambiguity(tool_name: str, serialized_input: str) -> Optional[str]:
    if serialized_input in ("{}", '""', "null", "None"):
        return f"Ambiguity-Gate blocked empty payload for tool '{tool_name}'"
    for pat in PLACEHOLDER_PATTERNS:
        m = pat.search(serialized_input)
        if m:
            return f"Ambiguity-Gate blocked unresolved placeholder '{m.group(0)}' in '{tool_name}'"
    return None