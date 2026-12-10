import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional


class AuditLedger:
    def __init__(self, ledger_path: str = ".sentinel/audit.jsonl") -> None:
        self.path = Path(ledger_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        lines = [ln.strip() for ln in self.path.read_text(encoding="utf-8-sig").splitlines() if ln.strip()]
        if not lines:
            return "0" * 64
        return json.loads(lines[-1]).get("hash", "0" * 64)

    def append(self, stage: str, tool: str, decision: str, reason: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        prev_hash = self._last_hash()
        entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "stage": stage,
            "tool": tool,
            "decision": decision,
            "reason": reason,
            "metadata": metadata or {},
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        entry["hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        with self.path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def verify_chain(self) -> bool:
        if not self.path.exists():
            return True
        prev_hash = "0" * 64
        for line in self.path.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            recorded_hash = record.pop("hash", "")
            if record.get("prev_hash") != prev_hash:
                return False
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
            if hashlib.sha256(canonical.encode("utf-8")).hexdigest() != recorded_hash:
                return False
            prev_hash = recorded_hash
        return True
