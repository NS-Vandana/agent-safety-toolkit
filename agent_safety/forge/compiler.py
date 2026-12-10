import json
from pathlib import Path
from typing import Dict, List


def discover_skills(skills_dir: str = "skills") -> List[Dict[str, str]]:
    root = Path(skills_dir)
    if not root.exists():
        return []
    skills: List[Dict[str, str]] = []
    for md_file in sorted(root.rglob("SKILL.md")):
        skills.append({
            "name": md_file.parent.name,
            "path": md_file.as_posix(),
            "content": md_file.read_text(encoding="utf-8-sig").strip(),
        })
    return skills


def compile_targets(repo_root: str = ".", profile: str = "default") -> Dict[str, str]:
    root = Path(repo_root)
    skills = discover_skills(str(root / "skills"))
    skill_block = "\n\n".join(f"### Skill: {s['name']}\n{s['content']}" for s in skills) or "_No custom skills mounted._"

    # 1. Claude Code (.claude/settings.json)
    claude_path = root / ".claude" / "settings.json"
    claude_path.parent.mkdir(parents=True, exist_ok=True)
    claude_cfg = {
        "hooks": {
            "PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": "python hooks/policy_gate.py"}]}],
            "PostToolUse": [{"matcher": "Edit|Write", "hooks": [{"type": "command", "command": "python hooks/post_gate.py"}]}],
        }
    }
    claude_path.write_text(json.dumps(claude_cfg, indent=2) + "\n", encoding="utf-8", newline="\n")

    # 2. Cursor (.cursor/rules/sentinel.mdc)
    cursor_path = root / ".cursor" / "rules" / "sentinel.mdc"
    cursor_path.parent.mkdir(parents=True, exist_ok=True)
    cursor_text = (
        f"---\ndescription: Sentinel Governance Policy ({profile})\nalwaysApply: true\n---\n\n"
        "Run `python hooks/policy_gate.py` before destructive commands and `python hooks/post_gate.py` after edits.\n\n"
        f"{skill_block}\n"
    )
    cursor_path.write_text(cursor_text, encoding="utf-8", newline="\n")

    # 3. VS Code Copilot (.github/copilot-instructions.md)
    vscode_path = root / ".github" / "copilot-instructions.md"
    vscode_path.parent.mkdir(parents=True, exist_ok=True)
    vscode_text = (
        f"# Sentinel Agent Governance ({profile})\n\n"
        "- Never modify `.env`, `.git/`, `id_rsa`, or `credentials.json`.\n"
        "- Verify Python edits with `python hooks/post_gate.py`.\n\n"
        f"{skill_block}\n"
    )
    vscode_path.write_text(vscode_text, encoding="utf-8", newline="\n")

    return {
        "claude_code": str(claude_path),
        "cursor": str(cursor_path),
        "vscode": str(vscode_path),
    }