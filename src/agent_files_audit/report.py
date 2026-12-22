"""検査結果（Finding）の集計と出力。hf-model-audit の report.py を元にしている。

違い: 「OK」という判定を出さない。該当がないときは NO_FINDINGS（検出なし）とし、
読めなかったファイルがあれば必ず件数を出す。
"""
from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("INFO", "WARN", "CRITICAL")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}

EXIT_NONE = 0
EXIT_WARN = 1
EXIT_CRITICAL = 2
EXIT_ERROR = 3

VERDICT_LABEL = {"NO_FINDINGS": "検出なし", "NOT_INSPECTED": "検査対象なし", "WARN": "要確認", "CRITICAL": "危険"}

# 端末のエスケープシーケンスや、表示を逆転させる文字を出力に混ぜない（検査対象は信用できない入力）
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")
_SECRET = re.compile(
    r"(sk-[A-Za-z0-9_-]{6}|gh[pousr]_[A-Za-z0-9]{4}|xox[abprs]-[A-Za-z0-9]{2}|AKIA[A-Z0-9]{4}|AIza[\w-]{4}|(?:Bearer|token=|key=|password=)\s*[\w-]{4})[\w./+=-]{8,}",
    re.I)


_PLUGIN_VERSION = re.compile(r"(.*[/\\]plugins[/\\]cache[/\\][^/\\]+[/\\][^/\\]+[/\\])([^/\\]*\d[^/\\]*)([/\\].*)?$")


def _version_key(v: str) -> list[tuple[int, int, str]]:
    return [(1, int(x), "") if x.isdigit() else (0, 0, x) for x in re.findall(r"\d+|[^\d.]+", v)]


def clean(s: str, limit: int = 180) -> str:
    """検査対象から取った文字列を、表示してよい形にする（制御文字を消し、キーらしい値を伏せる）。"""
    s = _UNSAFE.sub("?", s.replace("\n", " ").replace("\t", " ")).strip()
    s = _SECRET.sub(lambda m: m.group(1) + "***", s)
    return s if len(s) <= limit else s[:limit] + "…"


@dataclass
class Finding:
    severity: str
    check: str
    title: str
    detail: str = ""
    evidence: list[str] = field(default_factory=list)
    target: str = ""
    versions: list[str] = field(default_factory=list)      # 同じ結果だった、プラグインのほかの版

    def __post_init__(self) -> None:
        if self.severity not in _RANK:
            raise ValueError(f"unknown severity: {self.severity}")


@dataclass
class Coverage:
    """どこまで調べたか。調べられなかったものを黙って落とさないための記録。"""
    inspected: int = 0
    data_files: int = 0                                      # 画像・フォントなど。中身は見ていない
    uninspected: list[str] = field(default_factory=list)     # "パス: 理由"

    def __post_init__(self) -> None:
        # 1回の検査で大きなファイルに使える残り。出力には含めないので、フィールドにはしない
        from . import files
        self.large_left = files.MAX_LARGE_TOTAL
        self.hash_left = files.MAX_HASH_TOTAL

    def skip(self, path: object, reason: str) -> None:
        self.uninspected.append(f"{clean(str(path), 300)}: {reason}")


@dataclass
class Report:
    command: str
    target: str
    findings: list[Finding] = field(default_factory=list)
    coverage: Coverage = field(default_factory=Coverage)
    extra: dict[str, Any] = field(default_factory=dict)

    def add(self, severity: str, check: str, title: str, detail: str = "",
            evidence: list[str] | None = None, target: object = "") -> Finding:
        f = Finding(severity, check, title, detail, [clean(e, 700) for e in evidence or []], clean(str(target), 300))
        self.findings.append(f)
        return f

    def finish(self) -> None:
        """版違いの同じ結果をまとめ、未検査があれば要確認にする。"""
        self._merge_versions()
        if self.coverage.uninspected:
            self.add("WARN", "coverage.partial", f"検査できなかったものが {len(self.coverage.uninspected)} 件あります",
                     "中身を見ていないので、安全とも危険とも言えません。", self.coverage.uninspected)

    def _merge_versions(self) -> None:
        """plugins/cache/<配布元>/<名前>/<版>/ の違いだけで、内容が同じものを1件にする。"""
        groups: dict[tuple, list[tuple[str, Finding]]] = {}
        out: list[Finding] = []
        for f in self.findings:
            m = _PLUGIN_VERSION.match(f.target)
            if not m:
                out.append(f)
                continue
            key = (f.severity, f.check, f.title, f.detail, tuple(f.evidence), m.group(1), m.group(3))
            if key not in groups:
                out.append(f)
            groups.setdefault(key, []).append((m.group(2), f))
        for g in groups.values():
            newest = max(g, key=lambda x: _version_key(x[0]))
            first = g[0][1]
            first.target = newest[1].target
            first.versions = sorted((v for v, _ in g if v != newest[0]), key=_version_key)
        self.findings = out

    @property
    def verdict(self) -> str:
        worst = max((_RANK[f.severity] for f in self.findings), default=0)
        if worst == 0:
            # 1件も調べていないのに「検出なし」とは言わない（場所の指定まちがいなど）
            return "NO_FINDINGS" if self.coverage.inspected else "NOT_INSPECTED"
        return SEVERITIES[worst]

    def exit_code(self) -> int:
        return {"CRITICAL": EXIT_CRITICAL, "WARN": EXIT_WARN, "NOT_INSPECTED": EXIT_WARN}.get(self.verdict, EXIT_NONE)

    def to_dict(self) -> dict[str, Any]:
        return {"command": self.command, "target": self.target, "verdict": self.verdict,
                "findings": [asdict(f) for f in self.findings], "coverage": asdict(self.coverage),
                "extra": self.extra}


_COLORS = {"CRITICAL": "\033[1;31m", "WARN": "\033[33m", "NO_FINDINGS": "\033[32m", "NOT_INSPECTED": "\033[33m", "INFO": "\033[36m"}
_RESET = "\033[0m"


def render_text(report: Report, stream=None, verbose: bool = False, max_evidence: int = 8) -> None:
    stream = stream or sys.stdout
    color = not os.environ.get("NO_COLOR") and hasattr(stream, "isatty") and stream.isatty()

    def c(sev: str, text: str) -> str:
        return f"{_COLORS[sev]}{text}{_RESET}" if color else text

    print(f"== agent-files-audit {report.command}: {clean(report.target, 300)}", file=stream)
    for f in sorted(report.findings, key=lambda f: -_RANK[f.severity]):
        if f.severity == "INFO" and not verbose:
            continue
        print(f"[{c(f.severity, f.severity)}] {f.title}" + (f"\n    場所: {f.target}" if f.target else "")
              + (f"\n    ほかの版でも同じ: {', '.join(f.versions)}" if f.versions else ""), file=stream)
        for line in f.detail.splitlines():
            print(f"    {line}", file=stream)
        shown = f.evidence if verbose else f.evidence[:max_evidence]
        for ev in shown:
            print(f"    - {ev}", file=stream)
        if len(f.evidence) > len(shown):
            print(f"    … 他 {len(f.evidence) - len(shown)} 件（-v で全部表示）", file=stream)
    n = {s: sum(1 for f in report.findings if f.severity == s) for s in SEVERITIES}
    cov = report.coverage
    print(f"-- 判定: {c(report.verdict, VERDICT_LABEL[report.verdict])}  "
          f"(CRITICAL {n['CRITICAL']} / WARN {n['WARN']} / INFO {n['INFO']})", file=stream)
    print(f"   検査したファイル {cov.inspected} / 画像などの対象外 {cov.data_files} / 検査できず {len(cov.uninspected)}", file=stream)
    if report.verdict == "NOT_INSPECTED":
        print("   調べられるファイルがありませんでした。場所の指定を確かめてください。", file=stream)
    print("   ※ 「検出なし」は安全の保証ではありません。配布元と SKILL.md は自分の目で確かめてください。", file=stream)


def render_json(report: Report, stream=None) -> None:
    stream = stream or sys.stdout
    json.dump(report.to_dict(), stream, ensure_ascii=False, indent=2)
    stream.write("\n")
