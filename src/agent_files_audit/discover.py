"""スキル・指示ファイル・設定を探す。relic-backup の discover.py を元に、検査用に作り直した。

relic との違い: Git に入っているファイルも対象にする（clone したリポジトリの CLAUDE.md が危ないため）。
"""
from __future__ import annotations

import json
import os
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .files import inside, real, walk
from .instruction_check import INSTRUCTION_NAMES
from .profiles import home
from .report import Coverage

# プロジェクトの直下で探すもの
PROJECT_PATHS: dict[str, str] = {
    ".claude/skills": "skills", ".agents/skills": "skills", ".codex/skills": "skills", ".cursor/skills": "skills",
    ".gemini/skills": "skills", ".opencode/skills": "skills", ".github/skills": "skills", "skills": "skills",
    "CLAUDE.md": "instructions", "CLAUDE.local.md": "instructions", "AGENTS.md": "instructions", "GEMINI.md": "instructions",
    "QWEN.md": "instructions", ".claude/CLAUDE.md": "instructions", ".claude/rules": "instructions",
    ".cursorrules": "instructions", ".windsurfrules": "instructions", ".clinerules": "instructions",
    ".cursor/rules": "instructions", ".windsurf/rules": "instructions", ".kiro/steering": "instructions",
    ".github/copilot-instructions.md": "instructions",
    ".claude/agents": "agents", ".claude/commands": "agents", ".cursor/commands": "agents", ".gemini/commands": "agents",
    ".opencode/command": "agents", ".opencode/agent": "agents",
    ".claude/hooks": "hooks", ".cursor/hooks.json": "hooks", ".cursor/hooks": "hooks", ".codex/hooks.json": "hooks",
    ".claude/settings.json": "settings", ".claude/settings.local.json": "settings", ".codex/config.toml": "settings",
    ".vscode/tasks.json": "settings", ".aider.conf.yml": "settings", "opencode.json": "settings",
    ".mcp.json": "mcp", ".cursor/mcp.json": "mcp", ".vscode/mcp.json": "mcp", ".gemini/settings.json": "settings",
    "skills-lock.json": "locks",
}
PLUGIN_MCP = (".mcp.json", "plugin.json", "gemini-extension.json")
SKIP_DIRS = {"node_modules", ".venv", "venv", ".git", "__pycache__", ".cache", "dist", "build", "target", ".next",
             ".tox", ".mypy_cache", ".pytest_cache", "Library", ".Trash"}


@dataclass
class Unit:
    """検査の単位。スキル1つ、または「スキルに属さないファイル」のまとまり。"""
    name: str
    root: Path
    files: list[Path] = field(default_factory=list)
    is_skill: bool = True


def skill_units(root: Path, cov: Coverage) -> list[Unit]:
    """root の下のスキル。SKILL.md のないフォルダのファイルも「スキル以外」として必ず返す。

    直下にあるリンク（npx skills が張る ~/.claude/skills/x -> ~/.agents/skills/x）は実体までたどる。
    """
    base = real(root)
    units: list[Unit] = []
    claimed: set[Path] = set()

    def visit(d: Path, depth: int) -> None:
        d = real(d)
        if d in claimed:
            return
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError as e:
            cov.skip(d, f"フォルダを開けない（{e.__class__.__name__}）")
            return
        if any(e.name.lower() == "skill.md" for e in entries):
            claimed.add(d)
            units.append(Unit(d.name, d, walk(d, cov)))
            return
        if depth >= 6:
            return
        for e in entries:
            p = Path(e.path)
            try:
                if not e.is_dir():
                    if e.is_symlink() and not p.exists():
                        cov.skip(p, "リンク先がない")
                    continue
            except OSError:
                continue
            if e.name in (".git", "node_modules"):
                continue
            # 直下のリンクは外を指していてもたどる。深い所のリンクは中を指すものだけ
            if e.is_symlink() and depth > 0 and not inside(p, base):
                cov.skip(p, "フォルダの外を指すリンク")
                continue
            visit(p, depth + 1)

    visit(base, 0)
    # スキルに属さない残り。直下の外向きリンクは上でたどったので、ここでは数えない
    tmp = Coverage()
    loose = [f for f in walk(base, tmp, stop=claimed) if not any(inside(f, c) for c in claimed)]
    followed = {str(base / e) for e in (os.listdir(base) if base.is_dir() else []) if (base / e).is_symlink()}
    cov.uninspected += [u for u in tmp.uninspected if u.split(": ")[0] not in followed]
    if loose:
        units.append(Unit("（スキル以外のファイル）", base, loose, is_skill=False))
    return units


def find_repos(roots: list[Path], max_depth: int = 4) -> list[Path]:
    out: list[Path] = []
    for root in roots:
        root = real(root)
        for cur, dirs, _ in os.walk(root):
            here = Path(cur)
            if (here / ".git").exists():
                out.append(here)
                dirs[:] = []
                continue
            if len(here.parts) - len(root.parts) >= max_depth:
                dirs[:] = []
                continue
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (here / d).is_symlink())
    return sorted(set(out))


def project_found(repo: Path) -> dict[str, list[Path]]:
    out: dict[str, list[Path]] = {}
    for rel, kind in PROJECT_PATHS.items():
        p = repo / rel
        if p.exists():
            if rel == "skills" and not any(p.glob("*/SKILL.md")):
                continue
            out.setdefault(kind, []).append(p)
    return out


def is_instruction(p: Path) -> bool:
    return p.name.lower() in INSTRUCTION_NAMES or p.suffix.lower() == ".mdc"


# ---- フックなどが呼び出すスクリプト ----------------------------------------

def load_json(p: Path) -> Any:
    """JSON / JSONC。行コメントと末尾のカンマだけ許す。"""
    import re
    text = p.read_text(encoding="utf-8-sig", errors="replace")
    try:
        return json.loads(text)
    except ValueError:
        body = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", text, flags=re.S)
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", body))


def commands_in(o: Any) -> list[str]:
    """設定の中の "command" を、入れ子をたどって全部拾う。"""
    if isinstance(o, dict):
        got = []
        for k in ("command", "bash", "powershell"):
            v = o.get(k)
            if isinstance(v, str):
                args = o.get("args")
                got.append(" ".join([v, *[str(a) for a in args]]) if isinstance(args, list) else v)
        return got + [c for v in o.values() for c in commands_in(v)]
    if isinstance(o, list):
        return [c for v in o for c in commands_in(v)]
    return []


def scripts_in_command(cmd: str, base: Path | None = None, plugin_root: Path | None = None) -> list[Path]:
    """コマンド文字列から、実在するファイルを拾う。"""
    h = str(home())
    try:
        tokens = shlex.split(cmd, posix=os.name != "nt")
    except ValueError:
        tokens = cmd.split()
    out: list[Path] = []
    for t in tokens:
        t = t.strip("'\"")
        for var, val in (("CLAUDE_PLUGIN_ROOT", plugin_root), ("CLAUDE_PROJECT_DIR", base), ("HOME", h)):
            if val:
                t = t.replace("${%s}" % var, str(val)).replace("$" + var, str(val))
        if t.startswith("~"):
            t = h + t[1:]
        cands = [Path(t)] if os.path.isabs(t) else ([base / t] if base and ("/" in t or "\\" in t or "." in t) else [])
        for p in cands:
            try:
                if p.is_file() and p not in out:
                    out.append(p)
            except OSError:
                continue
    return out
