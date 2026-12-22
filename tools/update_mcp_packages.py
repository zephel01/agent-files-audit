"""既知の悪性パッケージのうち、名前に mcp を含むものを data/mcp_packages.json にまとめる（開発用）。

元データ: OpenSSF Malicious Packages（Apache-2.0） https://github.com/ossf/malicious-packages
  git clone --depth 1 --filter=blob:none --no-checkout https://github.com/ossf/malicious-packages mp
  python tools/update_mcp_packages.py mp
JSON として読むだけで、パッケージは取得しない。「すべての版」とされたものだけ、公開中の版の一覧を npm / PyPI に問い合わせる。
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "src/agent_files_audit/data/mcp_packages.json"
NAME = re.compile(r"(?:^|[^a-z])(?:mcp|modelcontextprotocol)(?:[^a-z]|$)", re.I)


def git(repo: str, *args: str, stdin: str | None = None) -> str:
    return subprocess.run(["git", "-C", repo, *args], input=stdin, capture_output=True, text=True, encoding="utf-8", check=True).stdout


def versions_of(affected: dict) -> list[str]:
    """すべての版なら ["*"]、ある版から後なら [">=1.2.3"]、それ以外は版の一覧。"""
    out: list[str] = list(affected.get("versions") or [])
    for r in affected.get("ranges") or []:
        ev = r.get("events") or []
        if r.get("type") == "GIT" or any("fixed" in e or "last_affected" in e for e in ev):
            continue
        for e in ev:
            if e.get("introduced") == "0":
                return ["*", *out]
            if "introduced" in e:
                out.append(">=" + e["introduced"])
    return sorted(set(out))


def published(eco: str, name: str) -> set[str]:
    """いま公開中の版。npm が差し替えた無害な目印（0.0.1-security など）は除く。"""
    url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}" if eco == "npm" else f"https://pypi.org/pypi/{name}/json"
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            d = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return set()
        raise
    return {v for v in d.get("versions" if eco == "npm" else "releases") or {} if "security" not in v}


def main(repo: str) -> None:
    paths = [p for p in git(repo, "ls-tree", "-r", "--name-only", "HEAD", "osv/malicious/npm", "osv/malicious/pypi").splitlines()
             if p.endswith(".json") and NAME.search(p.split("/", 3)[3].rsplit("/", 1)[0])]
    git(repo, "restore", "--source=HEAD", "--worktree", "--pathspec-from-file=-", stdin="\n".join(paths))
    pk: dict[str, dict] = {}
    for p in paths:
        d = json.loads((Path(repo) / p).read_text(encoding="utf-8"))
        if d.get("withdrawn"):
            continue
        for a in d["affected"]:
            eco = {"npm": "npm", "PyPI": "pypi"}.get(a["package"]["ecosystem"])
            v = versions_of(a)
            if not eco or not v:
                continue
            e = pk.setdefault(f"{eco}:{a['package']['name'].lower()}", {"id": d["id"], "versions": []})
            e["versions"] = sorted({*v, *e["versions"]})
    for k, e in pk.items():
        if "*" in e["versions"]:
            listed = set(e["versions"]) - {"*"}
            # 乗っ取られた後に復旧した正規のパッケージも「すべての版」と記録される。正常な版が公開中なら、列挙された版だけを使う
            alive = bool(listed) and bool(published(*k.split(":", 1)) - listed)
            e["versions"] = sorted(listed) if alive else ["*"]
            if alive:
                print("listed versions only:", k, e["versions"])
    head = {"_comment": "名前に mcp を含む既知の悪性パッケージ。tools/update_mcp_packages.py で作る。手で足すものは ioc.json の packages へ。",
            "credit": "OpenSSF Malicious Packages (Apache-2.0) https://github.com/ossf/malicious-packages",
            "commit": git(repo, "rev-parse", "HEAD").strip(), "updated": git(repo, "log", "-1", "--format=%cs").strip()}
    body = ",\n".join(f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in sorted(pk.items()))
    OUT.write_text(json.dumps(head, ensure_ascii=False, indent=1)[:-2] + ',\n "packages": {\n' + body + "\n }\n}\n", encoding="utf-8")
    print(len(pk), "packages /", sum(v["versions"] == ["*"] for v in pk.values()), "all versions")


if __name__ == "__main__":
    main(sys.argv[1])
