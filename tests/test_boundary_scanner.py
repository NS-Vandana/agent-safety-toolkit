import json
from pathlib import Path
import agent_safety.boundary.scanner as bc

def _write_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    contracts = {
        "forbid_private_submodules": True,
        "max_file_lines": 50,
        "layers": {"ui": ["ui/*"], "api": ["api/*"], "db": ["db/*"]},
        "allow": {"ui": ["api"], "api": ["db"], "db": []},
    }
    (tmp_path / "contracts.json").write_text(json.dumps(contracts), encoding="utf-8")
    for rel, content in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp_path

def test_clean_layered_architecture_passes(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, {
        "ui/view.py": "from api.service import get_data\ndef render(user_id: int) -> str:\n    return get_data(user_id)\n",
        "api/service.py": "from db.queries import fetch\ndef get_data(user_id: int) -> str:\n    return fetch(user_id)\n",
        "db/queries.py": "def fetch(user_id: int) -> str:\n    return 'ok'\n",
    })
    violations, _, telemetry = bc.audit_repository(repo, bc.load_contracts(repo / "contracts.json"))
    assert violations == []
    assert telemetry.overall_score == 100

def test_static_and_dynamic_import_evasion_caught(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, {
        "ui/bad_static.py": "import db.queries\n",
        "ui/bad_dynamic.py": "import importlib\nmod = importlib.import_module('db.queries')\n",
        "db/queries.py": "def fetch() -> None:\n    pass\n",
    })
    violations, _, _ = bc.audit_repository(repo, bc.load_contracts(repo / "contracts.json"))
    kinds = {v.import_kind for v in violations}
    assert "static" in kinds and "dynamic" in kinds

def test_private_submodule_and_sarif_mermaid(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, {
        "ui/sneaky.py": "from api._internal import secret_fn\nfrom db import queries\n",
        "api/_internal.py": "def secret_fn() -> None:\n    pass\n",
        "db/queries.py": "x = 1\n",
    })
    contracts = bc.load_contracts(repo / "contracts.json")
    violations, edges, _ = bc.audit_repository(repo, contracts)
    assert any(v.rule_id == "BG002" for v in violations)
    assert bc.to_sarif(violations)["version"] == "2.1.0"
    assert "ui -. VIOLATION .-> db" in bc.to_mermaid(contracts, edges, violations)
