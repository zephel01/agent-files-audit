"""既知の悪性スキルの配布元・ハッシュ・痕跡。"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path


@dataclass
class Ioc:
    updated: str = ""
    sources: dict[str, str] = field(default_factory=dict)        # 小文字の配布元 -> キャンペーン名
    file_sha256: dict[str, str] = field(default_factory=dict)
    decoy_sha256: dict[str, str] = field(default_factory=dict)
    source_warn_hosts: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    windows_files: list[str] = field(default_factory=list)
    windows_dirs: list[str] = field(default_factory=list)
    packages: dict[str, dict] = field(default_factory=dict)      # "npm:名前" / "pypi:名前" -> {id, versions}

    def merge(self, d: dict) -> None:
        for c in d.get("campaigns", []):
            for s in c.get("sources", []):
                self.sources[s.lower()] = c.get("name", "")
        for k in ("file_sha256", "decoy_sha256"):
            getattr(self, k).update({h.lower(): v for h, v in d.get(k, {}).items()})
        for k in ("source_warn_hosts", "domains", "windows_files", "windows_dirs"):
            getattr(self, k).extend(x for x in d.get(k, []) if x not in getattr(self, k))
        self.packages.update({k.lower(): v for k, v in d.get("packages", {}).items()})
        self.domains = [d.lower() for d in self.domains]
        self.updated = max(self.updated, d.get("updated", ""))

    def match_source(self, source: str) -> str | None:
        """'owner/repo'・URL・ホスト名のどれでも照合する。"""
        n = normalize_source(source)
        return self.sources.get(n) or self.sources.get(n.split("/")[0])

    def find_hosts(self, text: str) -> list[str]:
        """文章に含まれる既知の悪性ホスト。別の名前や番号の一部には一致させない。"""
        low = text.lower()
        return [d for d in self.domains if d in low and re.search(rf"(?<![\w-]){re.escape(d)}(?![\w-])", low)]

    def match_package(self, eco: str, name: str, version: str = "") -> str | None:
        """悪性として登録された版なら、その記録の番号。version が空なら、最新版が入るものとして見る。

        versions は ["*"]（すべての版）、[">=1.0.16"]、版の一覧のどれか。"?" は版が分からないとき。
        """
        rec = self.packages.get(f"{eco}:{name}")
        if not rec:
            return None
        for v in rec.get("versions", ["*"]):
            if v == "*" or (version and v == version):
                return rec.get("id") or name
            if v.startswith(">=") and (version in ("", "?") or _version(version) >= _version(v[2:])):
                return rec.get("id") or name
        return None

    def warn_host(self, source: str) -> str | None:
        host = normalize_source(source).split("/")[0]
        return next((h for h in self.source_warn_hosts if host == h or host.endswith("." + h)), None)


def _version(v: str) -> tuple[int, ...]:
    n = [int(x) for x in re.findall(r"\d+", re.split(r"[-+]", v)[0])]
    return tuple(n + [0] * (4 - len(n)))


def normalize_source(s: str) -> str:
    s = s.strip().lower()
    s = re.sub(r"^(git\+)?(https?|ssh|git)://", "", s)
    s = re.sub(r"^[\w.-]+@", "", s)
    m = re.match(r"^(?:www\.)?github\.com[/:]([\w.-]+)/([\w.-]+)", s)
    if m:
        return f"{m.group(1)}/{re.sub(r'[.]git$', '', m.group(2))}"
    return re.sub(r"\.git$", "", s.split("#")[0].split("?")[0].rstrip("/"))


def load(extra: list[Path] | None = None) -> Ioc:
    ioc = Ioc()
    for name in ("mcp_packages.json", "ioc.json"):
        ioc.merge(json.loads((resources.files("agent_files_audit") / "data" / name).read_text(encoding="utf-8")))
    for p in extra or []:
        ioc.merge(json.loads(Path(p).read_text(encoding="utf-8")))
    return ioc
