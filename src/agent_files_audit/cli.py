"""コマンドライン。list / host / scan"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, discover, files, ioc as ioc_mod, profiles
from .checks import Auditor
from .discover import Unit
from .report import EXIT_ERROR, Report, clean, render_json, render_text


def _plugin(a: Auditor, root: Path) -> None:
    """プラグイン（スキル・フックを含みうる）。"""
    for u in discover.skill_units(root, a.rep.coverage):
        a.unit(u)
    for hj in sorted(files.real(root).rglob("hooks.json")):
        d = a._parse(hj)
        pr = hj.parent.parent if hj.parent.name == "hooks" else hj.parent
        if d is not None:
            a.hooks(d, hj, pr, foreign=False, plugin_root=pr)
    for p in _mcp_files(files.real(root)):
        a.mcp(p, None, foreign=False)


def _mcp_files(root: Path) -> list[Path]:
    """プラグインや拡張が持つ、MCP サーバーの設定。"""
    return sorted(p for n in discover.PLUGIN_MCP for p in root.rglob(n) if "node_modules" not in p.relative_to(root).parts and p.is_file())


def audit_found(a: Auditor, found: dict[str, list[Path]], base: Path | None, foreign: bool) -> None:
    for p in found.get("locks", []):
        a.lock(p)
    for p in found.get("skills", []):
        for u in discover.skill_units(p, a.rep.coverage):
            a.unit(u)
    for p in found.get("plugins", []):
        _plugin(a, p)
    for kind in ("instructions", "agents", "hooks"):
        for p in found.get(kind, []):
            if kind == "hooks" and p.name == "hooks.json":
                a.hooks(a._parse(p), p, base, foreign)
            else:
                a.loose(kind, p if p.is_dir() else p.parent, [p], follow_top=not foreign)
    for p in found.get("settings", []):
        a.settings(p, base, foreign)
    for p in found.get("mcp", []):
        a.mcp(p, base, foreign)


def cmd_list(args: argparse.Namespace) -> int:
    cov = Report("list", "").coverage
    rows = []
    for prof in profiles.load_all().values():
        found = prof.found()
        if found:
            rows.append((prof.title, found))
    for repo in discover.find_repos([Path(os.path.expanduser(r)) for r in args.projects]):
        found = discover.project_found(repo)
        if found:
            rows.append((f"プロジェクト {repo}", found))
    data = []
    for title, found in rows:
        item = {"name": title, "found": {k: [str(p) for p in v] for k, v in found.items()}, "skills": []}
        for p in found.get("skills", []):
            item["skills"] += [{"name": u.name, "path": str(u.root)} for u in discover.skill_units(p, cov) if u.is_skill]
        data.append(item)
    if args.json:
        json.dump(data, sys.stdout, ensure_ascii=False, indent=2)
        print()
        return 0
    for it in data:
        print(f"■ {clean(it['name'], 300)}")
        for k, ps in it["found"].items():
            n = f"（{len(it['skills'])} 個）" if k == "skills" else ""
            print(f"  {profiles.LABELS[k]}{n}: " + ", ".join(clean(p, 300) for p in ps))
        if args.verbose:
            for s in it["skills"]:
                print(f"    - {clean(s['name'])}  {clean(s['path'], 300)}")
    if not data:
        print("対応しているツールは見つかりませんでした。")
    return 0


def cmd_host(args: argparse.Namespace) -> Report:
    rep = Report("host", str(profiles.home()))
    a = Auditor(rep, ioc_mod.load(args.ioc))
    tools = []
    for prof in profiles.load_all().values():
        found = prof.found()
        if found:
            tools.append(prof.title)
            audit_found(a, found, profiles.home(), foreign=False)
    repos = discover.find_repos([Path(os.path.expanduser(r)) for r in args.projects])
    for repo in repos:
        a.git_remote(repo)
        audit_found(a, discover.project_found(repo), repo, foreign=False)
    a.traces(args.deep)
    rep.extra.update(tools=tools, projects=[str(r) for r in repos])
    rep.add("INFO", "host.tools", "見つけたツール", "", tools or ["なし"])
    return rep


def cmd_scan(args: argparse.Namespace) -> Report:
    root = Path(os.path.expanduser(args.path))
    if not root.exists():
        raise FileNotFoundError(f"見つかりません: {root}")
    rep = Report("scan", str(root))
    a = Auditor(rep, ioc_mod.load(args.ioc))
    base = files.real(root)
    if base.is_file():
        a.unit(Unit(base.name, base.parent, [base], is_skill=base.name.lower() == "skill.md"))
        return rep
    a.git_remote(base)
    found = discover.project_found(base)
    # スキルと残りのファイル全部を見る（SKILL.md の外に置いたコードを見逃さない）
    for u in discover.skill_units(base, rep.coverage):
        a.unit(u)
    # 下の階層の設定も見る
    for f in files.walk(base, type(rep.coverage)()):
        rel = f.relative_to(base).as_posix()
        if "node_modules/" in rel:
            continue
        for tail, kind in discover.PROJECT_PATHS.items():
            if kind in ("settings", "mcp", "locks") or tail.endswith("hooks.json"):
                if rel == tail or rel.endswith("/" + tail):
                    k = "hooks" if tail.endswith("hooks.json") else kind
                    if f not in found.setdefault(k, []):
                        found[k].append(f)
        if f.name == "hooks.json" and f not in found.setdefault("hooks", []):
            found["hooks"].append(f)
    for f in _mcp_files(base):
        if f not in found.setdefault("mcp", []):
            found["mcp"].append(f)
    only = {k: v for k, v in found.items() if k in ("settings", "mcp", "locks")}
    only["hooks"] = [p for p in found.get("hooks", []) if p.name == "hooks.json"]
    audit_found(a, only, base, foreign=True)
    return rep


def main(argv: list[str] | None = None) -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="agent-files-audit",
                                 description="AI エージェントのスキル・指示ファイル・フック・設定を、実行せずに検査する（読み取り専用）")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="JSON で出力")
    common.add_argument("-v", "--verbose", action="store_true", help="INFO と、根拠の全件も表示")
    aud = argparse.ArgumentParser(add_help=False)
    aud.add_argument("--ioc", type=Path, action="append", default=[], help="追加の IOC（JSON）")
    proj = argparse.ArgumentParser(add_help=False)
    proj.add_argument("--projects", action="append", default=[], metavar="DIR", help="この下の Git リポジトリも見る（複数指定可）")
    sub.add_parser("list", parents=[common, proj], help="見つけたツールとスキルの一覧")
    h = sub.add_parser("host", parents=[common, aud, proj], help="端末に入っているものを全部検査")
    h.add_argument("--deep", action="store_true", help="Windows の LOCALAPPDATA 全体から痕跡を探す（時間がかかる）")
    s = sub.add_parser("scan", parents=[common, aud], help="フォルダを検査（入れる前のリポジトリなど）")
    s.add_argument("path")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "list":
            return cmd_list(args)
        rep = cmd_host(args) if args.cmd == "host" else cmd_scan(args)
        rep.finish()
        render_json(rep) if args.json else render_text(rep, verbose=args.verbose)
        return rep.exit_code()
    except (OSError, ValueError) as e:
        print(f"エラー: {clean(str(e), 400)}", file=sys.stderr)
        return EXIT_ERROR
