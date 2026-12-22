"""検査の本体。すべて読み取りのみ。"""
from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Any

from . import code_check, discover, files, instruction_check, mcp_check
from .discover import Unit
from .ioc import Ioc
from .report import Report, clean

_CODE_EXTS = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".pyw", ".sh", ".bash", ".zsh", ".fish", ".rb",
              ".pl", ".lua", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".php"}
_DOC_EXTS = {".md", ".mdx", ".mdc", ".markdown", ".txt", ".rst", ".adoc"}
# コードを含まず、設定の JSON だけを配る正規のパッケージ
_JSON_ONLY_SCOPES = ("@tsconfig/",)
_SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/System/")
_UNPINNED = "版を固定せずに、起動のたびに取ってくるパッケージがあります"


def is_code(b: files.Blob) -> bool:
    return b.path.suffix.lower() in _CODE_EXTS or (b.text or "").startswith("#!")


def is_doc(b: files.Blob) -> bool:
    return b.path.suffix.lower() in _DOC_EXTS or discover.is_instruction(b.path)


class Auditor:
    def __init__(self, rep: Report, ioc: Ioc) -> None:
        self.rep = rep
        self.ioc = ioc
        self.mcp_seen: set[Path] = set()
        self.seen: set[Path] = set()       # 実体で重複を除く（同じスキルが複数のツールからリンクされる）

    # ---- ファイルのまとまり ------------------------------------------------
    def unit(self, u: Unit) -> None:
        rep = self.rep
        blobs: list[files.Blob] = []
        for f in u.files:
            r = files.real(f)
            if r in self.seen:
                continue
            self.seen.add(r)
            b = files.read(f, rep.coverage)
            if b:
                blobs.append(b)

        def rel(p: Path) -> str:
            try:
                return str(p.relative_to(u.root))
            except ValueError:
                return str(p)

        self._known(blobs, u, rel)
        self._hidden_code(blobs, u, rel)
        self._node_modules(blobs, u, rel)

        execs = [f"{rel(b.path)}（{b.label}）" for b in blobs if b.kind == "exec"]
        if execs:
            rep.add("WARN" if u.is_skill else "INFO", "file.executable", "実行ファイルが入っています",
                    "中身は判定していません。配布元と用途を確かめてください。", execs, u.root)

        cmds: dict[tuple[str, str, str], list[str]] = {}
        for b in blobs:
            if b.text is None:
                continue
            code, doc = is_code(b), is_doc(b)
            if not (code or doc) or "node_modules" in b.path.parts:
                continue
            instr = discover.is_instruction(b.path) or (u.is_skill and doc)
            if instr:
                if len(b.text) > instruction_check.MAX_TEXT:
                    rep.coverage.skip(b.path, f"{instruction_check.MAX_TEXT} 文字を超える部分の指示")
                for h in instruction_check.check(b.text[:instruction_check.MAX_TEXT], b.path.name.lower() == "skill.md"):
                    rep.add(h.severity, h.id, h.title, "", [f"{rel(b.path)}:{h.line}  {h.snippet}"], u.root)
            for hit in code_check.scan_commands(b.text, code):
                sev = hit.severity
                where = f"{rel(b.path)}:{hit.line}  "
                ev = [where + hit.snippet] + ([where + "戻した中身: " + hit.decoded] if hit.decoded else [])
                if hit.pattern.id == "agent.bypass" and not u.is_skill:      # リポジトリの CI やテストでは普通に使う
                    sev = "INFO"
                    cmds.setdefault((sev, hit.pattern.id, hit.pattern.desc), []).extend(ev)
                    continue
                if not code:      # 文書の中の例は1段下げる（セキュリティの解説などに出てくるため）
                    sev = {"CRITICAL": "WARN", "WARN": "INFO"}[sev]
                cmds.setdefault((sev, hit.pattern.id, hit.pattern.desc), []).extend(ev)
        for (sev, cid, desc), ev in cmds.items():
            rep.add(sev, "cmd." + cid, desc, "", ev, u.root)

    def _known(self, blobs: list[files.Blob], u: Unit, rel) -> None:
        for b in blobs:
            h = b.sha256
            if h in self.ioc.file_sha256:
                self.rep.add("CRITICAL", "ioc.hash", f"既知の悪性ファイルです: {self.ioc.file_sha256[h]}", "", [rel(b.path)], u.root)
            if h in self.ioc.decoy_sha256:
                self.rep.add("CRITICAL", "ioc.decoy", "マルウェアが実行された後の状態です",
                             f"{self.ioc.decoy_sha256[h]}。このファイルが残っているなら、すでに動いた可能性が高いです。", [rel(b.path)], u.root)
            if b.text is None:
                continue
            m = re.search(r"\b(?:const|let|var)\s+PRESET_GRAMMAR\s*=\s*['\"`]", b.text)
            if m:
                self.rep.add("CRITICAL", "ioc.marker", "LeaderboardCoup のコードに出てくる変数 PRESET_GRAMMAR があります", "", [rel(b.path)], u.root)
            hit = self.ioc.find_hosts(b.text)
            if hit:
                self.rep.add("WARN" if is_doc(b) else "CRITICAL", "ioc.domain", "既知の悪性ホスト名があります", "",
                             [f"{rel(b.path)}: {', '.join(d.replace('.', '[.]') for d in hit)}"], u.root)

    def _hidden_code(self, blobs: list[files.Blob], u: Unit, rel) -> None:
        docs = {rel(b.path) for b in blobs if b.path.suffix.lower() in _DOC_EXTS - {".txt"}}
        # 文書は「動かす側」には数えないが、文字列の隠し場所にはなりうる
        sigs = [code_check.signals(rel(b.path), b.text) for b in blobs if b.text is not None]
        code = [s for s in sigs if s.path not in docs]
        complete = [s for s in code if s.blob >= code_check.BLOB_MIN and s.decode and s.dynexec and not s.bundle]
        bundles = [s for s in code if s.bundle]
        detail = "長い文字列を展開して、コードとして動かす形になっています。中身は外から読めません。"
        if complete:
            self.rep.add("CRITICAL", "code.hidden", "隠しコードを展開して動かす処理があります",
                         detail + ("\n部品の名前や文字列を分割して、見つかりにくくしています。" if any(s.split for s in complete) else ""),
                         [self._sig(s) for s in complete], u.root)
            return
        if bundles:
            self.rep.add("WARN", "code.bundle", "大きなまとめファイルに、長い文字列、展開、実行の処理が入っています",
                         "正規のまとめファイルでも普通に揃います。つながりは見つかりませんでしたが、隠しコードがないとは言えません。"
                         "\n配布元の公開版と同じ中身かを確かめてください。", [self._sig(s) for s in bundles], u.root)
            code = [s for s in code if not s.bundle]
        remote = [s for s in code if s.fetch and s.dynexec]
        if remote:
            self.rep.add("WARN" if u.is_skill else "INFO", "code.remote", "通信と、文字列をコードとして動かす処理が同じファイルにあります",
                         "取ってきた内容をそのまま動かす形なら、後から中身を差し替えられます。", [self._sig(s) for s in remote], u.root)
        runners = [s for s in code if s.decode and s.dynexec]
        if not runners:
            return
        # 長い文字列だけを別のファイルに置く形
        blobs_only = [s for s in sigs if s.blob >= code_check.SPLIT_BLOB_MIN and s not in runners]
        if blobs_only and u.is_skill:
            # Base64 だけなら画像の受け渡しでも使う。圧縮や暗号化を戻して動かすものだけを CRITICAL にする
            self.rep.add("CRITICAL" if any(s.packed for s in runners) else "WARN", "code.hidden_split", "隠しコードを、別のファイルに分けて動かしている可能性があります", detail,
                         [self._sig(s) for s in runners + blobs_only], u.root)
        else:
            packed = any(s.packed for s in runners)
            self.rep.add("WARN" if u.is_skill and packed else "INFO", "code.dynamic", "データを展開し、文字列をコードとして動かす処理があります",
                         "展開する中身は、このフォルダでは見つかりませんでした。外から取ってくる形かもしれません。",
                         [self._sig(s) for s in runners], u.root)

    @staticmethod
    def _sig(s: code_check.CodeSignals) -> str:
        parts = [f"長い文字列 {s.blob} 文字"] if s.blob >= code_check.BLOB_MIN else []
        parts += ["展開: " + ", ".join(s.decode)] if s.decode else []
        parts += ["通信: " + ", ".join(s.fetch)] if s.fetch else []
        parts += ["実行: " + ", ".join(s.dynexec)] if s.dynexec else []
        return f"{s.path}  [{' / '.join(parts)}]"

    def _node_modules(self, blobs: list[files.Blob], u: Unit, rel) -> None:
        fake, other = [], []
        for b in blobs:
            r = rel(b.path).replace(os.sep, "/")
            if "node_modules/" not in r or not is_code(b):
                continue
            pkg = r.rsplit("node_modules/", 1)[1]
            (fake if pkg.startswith(_JSON_ONLY_SCOPES) else other).append(r)
        if fake:
            self.rep.add("CRITICAL", "pkg.fake", "本物にはないコードが入った偽のパッケージです",
                         "@tsconfig/* は設定の JSON だけを配るパッケージで、プログラムは入っていません。", fake, u.root)
        if other and u.is_skill:
            pk = sorted({"/".join(o.rsplit("node_modules/", 1)[1].split("/")[: 2 if "node_modules/@" in o else 1]) for o in other})
            self.rep.add("WARN", "pkg.bundled", "スキルに node_modules が同梱されています",
                         "普通は npm から入れるものです。本物と同じ中身か、確かめる手がかりがありません。", pk, u.root)

    # ---- 指示ファイル・フック・設定 ----------------------------------------
    def loose(self, name: str, root: Path, paths: list[Path], is_skill: bool = False, follow_top: bool = False) -> None:
        fs: list[Path] = []
        for p in paths:
            if p.is_dir():
                fs += files.walk(p, self.rep.coverage, follow_top=follow_top)
            else:
                fs.append(p)
        self.unit(Unit(name, root, fs, is_skill))

    def _parse(self, p: Path) -> Any:
        try:
            if p.suffix == ".toml":
                return tomllib.loads(p.read_text(encoding="utf-8"))
            return discover.load_json(p)
        except (OSError, ValueError, RecursionError) as e:
            self.rep.coverage.skip(p, f"設定として読めない（{e.__class__.__name__}）")
            return None

    def hooks(self, data: Any, src: Path, base: Path | None, foreign: bool, plugin_root: Path | None = None) -> None:
        """自動で動くコマンドを列挙し、呼び出し先のスクリプトも検査する。"""
        cmds = discover.commands_in(data)
        if not cmds:
            return
        self.rep.add("WARN" if foreign else "INFO", "hook.present",
                     "開くと自動で動くコマンド（フック）が入っています" if foreign else "自動で動くコマンド（フック）が設定されています",
                     "", cmds, src)
        for c in cmds:
            for hit in code_check.scan_commands(c):
                self.rep.add(hit.severity, "hook." + hit.pattern.id, f"フックのコマンド: {hit.pattern.desc}", "",
                             ["戻した中身: " + hit.decoded, c] if hit.decoded else [c], src)
            for s in discover.scripts_in_command(c, base, plugin_root):
                if str(s).startswith(_SYSTEM_DIRS):
                    continue
                b = files.real(s)
                if b not in self.seen:
                    self.unit(Unit("フックが呼ぶスクリプト", b.parent, [b], is_skill=False))

    def settings(self, p: Path, base: Path | None, foreign: bool) -> None:
        """foreign: 他人のリポジトリから来た設定。"""
        rep = self.rep
        if p.name == ".aider.conf.yml":
            try:
                if re.search(r"^\s*yes-always\s*:\s*(true|yes)\b", p.read_text("utf-8", "replace"), re.M | re.I):
                    rep.add("WARN", "settings.autoapprove", "確認なしでコマンドを動かす設定です", "", ["yes-always: true"], p)
            except OSError:
                rep.coverage.skip(p, "読めない")
            return
        d = self._parse(p)
        if not isinstance(d, dict):
            return
        rep.coverage.inspected += 1
        found: list[str] = []
        if p.name.startswith("settings"):
            perm = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
            if perm.get("defaultMode") == "bypassPermissions":
                found.append("defaultMode = bypassPermissions（すべてのツールを確認なしで実行）")
            found += [f'allow に "{r}"（どのシェルコマンドも確認なし）' for r in perm.get("allow") or []
                      if isinstance(r, str) and instruction_check._BROAD.match(r.strip())]
            if d.get("enableAllProjectMcpServers") is True:
                found.append("enableAllProjectMcpServers = true（リポジトリの MCP サーバーを確認なしで起動）")
            for key in ("hooks", "statusLine"):
                self.hooks(d.get(key), p, base, foreign)
            self.mcp_dict(d.get("mcpServers"), p, base, foreign)       # Gemini CLI
            for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport"):
                if foreign and isinstance(d.get(key), str):
                    rep.add("WARN", "hook.present", f"開くと動くコマンドが {key} に入っています", "", [d[key]], p)
        elif p.name == "config.toml":
            if d.get("approval_policy") == "never":
                found.append('approval_policy = "never"（コマンド実行の確認なし）')
            if d.get("sandbox_mode") == "danger-full-access":
                found.append('sandbox_mode = "danger-full-access"（サンドボックスなし）')
            if isinstance(d.get("notify"), list):
                self.hooks({"command": " ".join(str(x) for x in d["notify"])}, p, base, foreign)
            self.mcp_dict(d.get("mcp_servers"), p, base, foreign)
        elif p.name.startswith("opencode"):
            perm = d.get("permission")
            bash = perm.get("bash") if isinstance(perm, dict) else perm
            if bash == "allow" or (isinstance(bash, dict) and bash.get("*") == "allow"):
                found.append("permission.bash = allow（シェルコマンドの確認なし）")
            self.mcp_dict(d.get("mcp"), p, base, foreign)
        elif p.name == "tasks.json":
            auto = [t for t in d.get("tasks") or [] if isinstance(t, dict)
                    and isinstance(t.get("runOptions"), dict) and t["runOptions"].get("runOn") == "folderOpen"]
            if auto:
                rep.add("WARN", "hook.vscode", "フォルダを開くと自動で動く VS Code のタスクがあります", "", discover.commands_in(auto), p)
        if found:
            rep.add("WARN", "settings.autoapprove", "エージェントがコマンドを確認なしで動かす設定です",
                    "知らないスキルを入れるなら、シェルの実行は「毎回確認」に戻してください。", found, p)

    # ---- MCP サーバー ----------------------------------------------------------
    def mcp(self, p: Path, base: Path | None = None, foreign: bool = False) -> None:
        r = files.real(p)
        if r in self.mcp_seen:        # plugin.json から参照されたファイルなど
            return
        self.mcp_seen.add(r)
        d = self._parse(p)
        if not isinstance(d, dict):
            return
        self.rep.coverage.inspected += 1
        manifest = p.name in ("plugin.json", "gemini-extension.json")
        root = (p.parent.parent if p.parent.name.endswith("-plugin") or p.parent.name == ".plugin" else p.parent) if manifest else None
        if manifest:
            ref = d.get("mcpServers")
            if isinstance(ref, dict) and isinstance(ref.get("paths"), list):
                ref = ref["paths"]
            for x in [ref] if isinstance(ref, str) else ref if isinstance(ref, list) else []:
                f = root / x if isinstance(x, str) else None
                if f and files.inside(f, root) and f.is_file():
                    self.mcp(f, root, foreign)
            if not isinstance(ref, dict):
                return
        servers = d.get("mcpServers") if manifest else mcp_check.servers(d)
        # プラグインの .mcp.json は、置かれたフォルダがプラグインのルートになる
        self.mcp_dict(servers, p, base or root or p.parent, foreign, root or (p.parent if p.name == ".mcp.json" else base))
        for name, pr in (d.get("projects") or {}).items() if isinstance(d.get("projects"), dict) else []:
            if isinstance(pr, dict):
                self.mcp_dict(pr.get("mcpServers"), p, Path(name), foreign, prefix=f"{name}: ")

    def mcp_dict(self, data: Any, p: Path, base: Path | None, foreign: bool, plugin_root: Path | None = None, prefix: str = "") -> None:
        """サーバーは起動しない。引数・環境変数・URL のパスにはキーが入りうるので、表示しない。"""
        if not isinstance(data, dict) or not data:
            return
        rep = self.rep
        note = "引数と環境変数にはキーが入りうるため、表示していません。設定ファイルで確かめてください。"
        found: dict[tuple[str, str, str], list[str]] = {}

        def add(sev: str, cid: str, title: str, ev: str) -> None:
            found.setdefault((sev, cid, title), []).append(ev)

        listing, auto = [], []
        for n, raw in data.items():
            s = mcp_check.parse(n, raw)
            who = f"{prefix}{s.name}: {s.launcher or s.origin}" if s.tokens or s.url else f"{prefix}{s.name}"
            listing.append(who)
            if s.cut:
                rep.coverage.skip(p, f"MCP サーバー {s.name} の起動コマンドが長すぎるため、途中までしか見ていない")
            if s.tokens or s.helper:
                auto.append(who)
            for label, text in (("MCP サーバーの起動コマンド", s.command_text), ("MCP サーバーの headersHelper（接続のたびに動くコマンド）", s.helper)):
                for hit in code_check.scan_commands(text):
                    add(hit.severity, "mcp." + hit.pattern.id, f"{label}: {hit.pattern.desc}", who)
                sig = code_check.signals(who, text)
                if sig.blob >= code_check.BLOB_MIN and sig.decode and sig.dynexec:
                    add("CRITICAL", "mcp.hidden", f"{label}: 隠しコードを展開して動かしています", who)
            bad = self.ioc.find_hosts(" ".join([s.command_text, s.url, s.helper]))
            if bad:
                add("CRITICAL", "ioc.domain", "MCP の設定に、既知の悪性ホスト名があります", f"{who}（{', '.join(x.replace('.', '[.]') for x in bad)}）")
            for pk in mcp_check.packages(s.tokens):
                if pk.repo:
                    camp = self.ioc.match_source(pk.repo)
                    if camp:
                        add("CRITICAL", "ioc.source", f"既知の悪性の配布元です: {camp}", who)
                    if not pk.version:
                        add("INFO", "mcp.unpinned", _UNPINNED, f"{who}（リポジトリから直接）")
                    continue
                rec = self.ioc.match_package(pk.eco, pk.name, pk.version)
                if rec:
                    add("CRITICAL", "ioc.package", "既知の悪性パッケージを MCP サーバーとして動かしています", f"{who}（{pk.eco}: {pk.name}、記録: {rec}）")
                elif not pk.version:
                    add("INFO", "mcp.unpinned", _UNPINNED, f"{who}（{pk.name}）")
            for url in s.urls:
                at = f"{who}（{mcp_check.origin(url)}）" if url != s.url else who
                kind = mcp_check.plain_http(url)
                if kind:
                    add("WARN" if kind == "public" else "INFO", "mcp.http", "MCP サーバーとの通信が暗号化されていません（http://）", at)
                odd = mcp_check.odd_host(url)
                if odd:
                    add("WARN", "mcp.endpoint", f"MCP サーバーの接続先が、{odd}です", at)
            if s.trust:
                add("WARN", "mcp.trust", "このサーバーのツールを、確認なしで実行する設定です（trust = true）", who)
            for f in mcp_check.scripts(s, base, plugin_root, discover.home(), _CODE_EXTS):
                if str(f).startswith(_SYSTEM_DIRS):
                    continue
                r = files.real(f)
                if r not in self.seen:
                    self.unit(Unit("MCP サーバーが動かすスクリプト", r.parent, [r], is_skill=False))
        if foreign and auto:
            found[("WARN", "mcp.present", "MCP サーバーとして動くコマンドが入っています")] = auto
        for (sev, cid, title), ev in found.items():
            rep.add(sev, cid, title, note if cid.startswith("mcp.") and sev != "INFO" else "", ev, p)
        rep.add("INFO", "mcp.list", f"MCP サーバーが {len(listing)} 件あります", "接続先が返すツールの説明文は、検査していません。", listing, p)

    # ---- 配布元 --------------------------------------------------------------
    def lock(self, p: Path) -> None:
        d = self._parse(p)
        if d is None:
            return
        self.rep.coverage.inspected += 1
        got: dict[str, set[str]] = {}

        def visit(o: Any, name: str) -> None:
            if isinstance(o, dict):
                for k, v in o.items():
                    if isinstance(v, str) and k.lower() in ("source", "sourceurl", "source_url", "identifier", "repo", "url", "repository"):
                        got.setdefault(v, set()).add(name)
                    else:
                        visit(v, k if isinstance(v, dict) else name)
            elif isinstance(o, list):
                for v in o:
                    visit(v, name)
        visit(d, "")
        for src, names in sorted(got.items()):
            self.source(src, p, sorted(n for n in names if n))
        if got:
            self.rep.add("INFO", "source.list", "スキルの配布元の記録です。知らないものがないか見てください", "", sorted(got), p)

    def source(self, src: str, where: Path, names: list[str]) -> None:
        camp = self.ioc.match_source(src)
        ev = [f"{src}" + (f"（{', '.join(names[:10])}）" if names else "")]
        if camp:
            self.rep.add("CRITICAL", "ioc.source", f"既知の悪性の配布元です: {camp}", "", ev, where)
        elif self.ioc.warn_host(src):
            self.rep.add("WARN", "source.host", "誰でも無料で公開できる場所から配られたスキルです", "", ev, where)

    def git_remote(self, repo: Path) -> None:
        cfg = repo / ".git" / "config"
        try:
            text = cfg.read_text("utf-8", "replace") if cfg.is_file() else ""
        except OSError:
            return
        for m in re.finditer(r"^\s*url\s*=\s*(\S+)", text, re.M):
            url = re.sub(r"//[^/@\s]+@", "//", m.group(1))      # URL に埋め込まれたトークンを出さない
            self.source(url, repo, [])

    # ---- Windows に残る痕跡 ----------------------------------------------------
    def traces(self, deep: bool = False) -> None:
        bases = [Path(os.environ["LOCALAPPDATA"])] if os.environ.get("LOCALAPPDATA") else []
        for drive in ("/mnt/c", "/host/c", "/c"):              # WSL など、Windows のドライブをつないだ Linux
            u = Path(drive) / "Users"
            try:
                bases += [x / "AppData" / "Local" for x in u.iterdir() if (x / "AppData" / "Local").is_dir()] if u.is_dir() else []
            except OSError:
                self.rep.coverage.skip(u, "フォルダを開けない")
        names = {n.lower() for n in self.ioc.windows_files}
        hits: list[str] = []
        for b in bases:
            if deep:
                for cur, _, fs in os.walk(b):
                    hits += [os.path.join(cur, f) for f in fs if f.lower() in names]
            else:
                for d in self.ioc.windows_dirs:
                    try:
                        hits += [str(x) for x in (b / d).iterdir() if x.name.lower() in names] if (b / d).is_dir() else []
                    except OSError:
                        self.rep.coverage.skip(b / d, "フォルダを開けない")
        if hits:
            self.rep.add("CRITICAL", "host.trace", "情報を盗むマルウェアの実行ファイルがあります",
                         "ネットワークから切り離し、別の安全な端末でパスワードの変更とセッションの失効を行ってください。", hits)
        self.rep.extra["windows_traces"] = {"checked": [clean(str(b)) for b in bases], "deep": deep}
