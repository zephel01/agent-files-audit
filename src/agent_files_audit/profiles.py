"""ツールごとの定義（profiles/*.toml）。relic-backup の profiles.py を元に、検査用に作り直した。

relic との違い: 除外しない（プラグインのキャッシュも見る）、リンクは呼び出し側で実体まで追う。
"""
from __future__ import annotations

import glob
import os
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

KINDS: list[tuple[str, str]] = [
    ("skills", "スキル"), ("instructions", "指示ファイル"), ("agents", "エージェント・コマンド"),
    ("hooks", "フック・スクリプト"), ("plugins", "プラグイン"), ("settings", "設定"), ("mcp", "MCP 設定"),
    ("locks", "配布元の記録"),
]
LABELS = dict(KINDS)


def home() -> Path:
    return Path(os.path.expanduser("~"))


@dataclass
class Profile:
    name: str
    title: str
    home_env: str = ""
    home_default: str = ""
    note: str = ""
    raw: dict[str, list[str]] = field(default_factory=dict)

    def resolve(self, kind: str) -> list[Path]:
        out: list[Path] = []
        for pat in self.raw.get(kind, []):
            base = (os.environ.get(self.home_env, "") if self.home_env else "") or self.home_default
            pat = pat.replace("$HOME_DIR", base)
            if "$" in pat:
                pat = os.path.expandvars(pat)
                if "$" in pat:       # 未定義の環境変数（Windows 以外の APPDATA など）
                    continue
            if pat.startswith("~"):
                pat = str(home()) + pat[1:]
            hits = sorted(glob.glob(pat)) if any(c in pat for c in "*?[") else [pat]
            for h in hits:
                p = Path(h)
                if p.exists() and p not in out:
                    out.append(p)
        return out

    def found(self) -> dict[str, list[Path]]:
        return {k: ps for k, _ in KINDS if (ps := self.resolve(k))}


def load_all(user_dir: Path | None = None) -> dict[str, Profile]:
    out: dict[str, Profile] = {}
    texts = [e.read_text(encoding="utf-8") for e in
             sorted((resources.files("agent_files_audit") / "profiles").iterdir(), key=lambda e: e.name)
             if e.name.endswith(".toml")]
    user_dir = user_dir or home() / ".config" / "agent-files-audit" / "profiles"
    if user_dir.is_dir():
        texts += [f.read_text(encoding="utf-8") for f in sorted(user_dir.glob("*.toml"))]
    for t in texts:
        d = tomllib.loads(t)
        out[d["name"]] = Profile(d["name"], d.get("title", d["name"]), d.get("home_env", ""),
                                 d.get("home_default", ""), d.get("note", ""),
                                 {k: list(v) for k, v in d.get("paths", {}).items()})
    return out
