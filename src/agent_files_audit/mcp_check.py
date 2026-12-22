"""MCP サーバーの設定を読み解く部品。サーバーは起動せず、接続もしない。

引数・環境変数・URL のパスにはキーが入りうるため、ここから先の表示には使わない。
"""
from __future__ import annotations

import ipaddress
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_SHELLS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"}
_INTERPRETERS = {"node", "nodejs", "bun", "deno", "tsx", "ts-node", "python", "python3", "ruby", "perl", "php", "uv"} | _SHELLS
_RUNNERS = {("npx",): "npm", ("bunx",): "npm", ("pnpx",): "npm", ("npm", "exec"): "npm", ("npm", "x"): "npm", ("pnpm", "dlx"): "npm",
            ("yarn", "dlx"): "npm", ("bun", "x"): "npm", ("uvx",): "pypi", ("uv", "tool", "run"): "pypi", ("pipx", "run"): "pypi"}
_PKG_FLAGS = {"npm": {"-p", "--package"}, "pypi": {"--from", "--with", "--spec"}}
_MAIN_FLAGS = {"-p", "--package", "--from", "--spec"}       # これがあれば、後に続く名前はパッケージではなくコマンド名
_VALUE_FLAGS = {"npm": {"--registry", "--prefix", "--cache", "--userconfig", "-w", "--workspace"},
                "pypi": {"-p", "--python", "--index-url", "-i", "--index", "--default-index", "--extra-index-url", "--with-editable",
                         "--with-requirements", "--cache-dir", "--directory", "--project", "--env-file"}}
MAX_TOKENS = 1000            # 1つのサーバーで見る引数の数と長さ（超えた分は「検査できず」に数える）
MAX_CHARS = 100_000
_BRIDGES = {"mcp-remote", "supergateway"}
# 誰でもすぐに作れて、相手が誰かを確かめにくい公開先
_TUNNELS = ("ngrok.io", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-free.dev", "trycloudflare.com", "loca.lt", "lhr.life",
            "localhost.run", "serveo.net", "serveousercontent.com", "pinggy.link", "pinggy.io", "devtunnels.ms", "webhook.site")
_IP_DNS = ("sslip.io", "nip.io")           # 名前の中に書いた IP アドレスにつながる
_COMMIT = re.compile(r"[#@][0-9a-f]{40}$", re.I)


@dataclass
class Package:
    eco: str                     # npm / pypi
    name: str
    version: str = ""            # 固定されているときだけ
    repo: str = ""               # GitHub などから直接取るとき


@dataclass
class Server:
    name: str
    tokens: list[str] = field(default_factory=list)       # 起動コマンドと引数
    env: dict[str, str] = field(default_factory=dict)
    cwd: str = ""
    url: str = ""
    helper: str = ""             # 接続のたびにシェルで動くコマンド（Claude Code の headersHelper）
    trust: bool = False          # Gemini CLI: ツールの実行を確認しない
    cut: bool = False            # 長すぎるため、途中までしか見ていない

    @property
    def launcher(self) -> str:
        """表示してよい、コマンドの名前だけ。"""
        return _base(self.tokens[0]) if self.tokens else ""

    @property
    def origin(self) -> str:
        """表示してよい、接続先のホストまで。"""
        return origin(self.url)

    @property
    def urls(self) -> list[str]:
        """接続先。mcp-remote のように、引数で受け取った URL へ中継するものも含む。"""
        got = [self.url] if self.url else []
        if any(p.name in _BRIDGES for p in packages(self.tokens)) or self.launcher.lower() in _BRIDGES:
            got += [t for t in _flat(self.tokens) if re.match(r"(?:https?|wss?)://", t, re.I)]
        return list(dict.fromkeys(got))

    @property
    def command_text(self) -> str:
        env = "".join(f"{k}={v}\n" for k, v in self.env.items())
        return env + " ".join(self.tokens)


def origin(url: str) -> str:
    try:
        u = urlsplit(url)
        return f"{u.scheme}://{u.hostname or ''}" + (f":{u.port}" if u.port else "")
    except ValueError:
        return "（URL を読めない）"


def _base(token: str) -> str:
    return re.sub(r"\.(?:exe|cmd|bat)$", "", re.split(r"[/\\]", token.strip("'\""))[-1], flags=re.I)


def _exists(p: str) -> bool:
    try:
        return Path(p).exists()
    except (OSError, ValueError):       # 長すぎる名前など
        return False


def split(cmd: str) -> list[str]:
    try:
        lx = shlex.shlex(cmd, posix=os.name != "nt", punctuation_chars=True)
        lx.whitespace_split, lx.commenters = True, ""
        return [t.strip("'\"") for t in lx]
    except ValueError:
        return cmd.split()


def servers(data: Any) -> dict[str, Any]:
    """設定ファイル全体から、サーバーの一覧を取り出す。"""
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers"):           # servers は VS Code
        if isinstance(data.get(key), dict):
            return data[key]
    # プラグインの .mcp.json には、外側の mcpServers を省いた形もある
    flat = {k: v for k, v in data.items() if isinstance(v, dict) and (v.keys() & {"command", "url", "httpUrl"})}
    return flat


def parse(name: str, d: Any) -> Server:
    s = Server(str(name))
    if not isinstance(d, dict):
        return s
    cmd, args = d.get("command"), d.get("args")
    if isinstance(cmd, list):                       # opencode
        s.tokens = [str(x) for x in cmd]
    elif isinstance(cmd, str) and cmd.strip():
        # 1つの文字列に引数まで書く形。空白を含むパスを切らないよう、引数が別にあるときや実在するときは分けない
        s.tokens = [cmd] if args or _exists(cmd) else split(cmd)
    if isinstance(args, list):
        s.tokens += [str(x) for x in args]
    elif isinstance(args, str):
        s.tokens += split(args)
    env = d.get("env") if isinstance(d.get("env"), dict) else d.get("environment")
    s.env = {str(k): str(v) for k, v in env.items()} if isinstance(env, dict) else {}
    s.cwd = d["cwd"] if isinstance(d.get("cwd"), str) else ""
    s.url = next((d[k] for k in ("url", "httpUrl", "serverUrl") if isinstance(d.get(k), str)), "")
    s.helper = d["headersHelper"] if isinstance(d.get("headersHelper"), str) else ""
    s.trust = d.get("trust") is True
    total = 0
    for i, t in enumerate(s.tokens):
        total += len(t)
        if i >= MAX_TOKENS or total > MAX_CHARS:
            s.tokens, s.cut = [*s.tokens[:i], t[:max(0, MAX_CHARS - total + len(t))]], True
            break
    if len(s.helper) > MAX_CHARS:
        s.helper, s.cut = s.helper[:MAX_CHARS], True
    return s


def _defaults(url: str) -> str:
    return re.sub(r"\$\{[^}:]+:-([^}]*)\}", r"\1", url)       # ${変数:-既定値}


def odd_host(url: str) -> str:
    """相手を確かめにくい接続先なら、その説明。"""
    try:
        host = (urlsplit(_defaults(url)).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if any(host == t or host.endswith("." + t) for t in _TUNNELS):
        return "誰でもすぐに作れる一時的な公開先"
    if any(host.endswith("." + t) for t in _IP_DNS) or re.fullmatch(r"\d+|0x[0-9a-f.x]+", host):
        return "IP アドレスを直接指すもの"
    try:
        return "IP アドレスを直接指すもの" if ipaddress.ip_address(host).is_global else ""
    except ValueError:
        return ""


def plain_http(url: str) -> str:
    """暗号化されない接続なら "public" か "private"（家庭内・社内のアドレス）。自分の端末なら空。"""
    url = _defaults(url)
    if not url.lower().startswith(("http://", "ws://")):
        return ""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return "public"
    if not host or "$" in host or host == "localhost" or host.endswith(".localhost") or host == "host.docker.internal":
        return ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "private" if "." not in host or host.endswith((".local", ".internal", ".lan")) else "public"
    if ip.is_loopback:
        return ""
    return "public" if ip.is_global else "private"       # Tailscale などの 100.64.0.0/10 も private


def _flat(tokens: list[str]) -> list[str]:
    """bash -c "npx …" のような入れ子の中も見えるようにする。"""
    out = list(tokens)
    if any(_base(t).lower() in _SHELLS for t in tokens):
        for t in tokens:
            if " " in t.strip():
                out += split(t)
    return out[:10 * MAX_TOKENS]


def packages(tokens: list[str]) -> list[Package]:
    """npx や uvx などが、その場で取ってきて動かすパッケージ。"""
    toks, out, done = _flat(tokens), [], 0
    for i in range(len(toks)):
        names = [_base(toks[i]).lower(), *[t.lower() for t in toks[i + 1: i + 3]]]
        run = next((r for r in _RUNNERS if tuple(names[: len(r)]) == r), None)
        if run and i >= done:           # 読み終えた引数を読み直さない（入れ子で遅くならないように）
            eco = _RUNNERS[run]
            specs, done = _specs(toks, i + len(run), eco)
            out += [p for spec in specs if (p := _package(spec, eco))]
        m = re.search(r"node_modules[/\\]((?:@[^/\\]+[/\\])?[^/\\]+)", toks[i])
        if m:
            out.append(Package("npm", m.group(1).replace("\\", "/").lower(), "?"))
    return list({(p.eco, p.name, p.version, p.repo): p for p in out}.values())


def _specs(toks: list[str], i: int, eco: str) -> tuple[list[str], int]:
    """(取ってくるパッケージの指定, 読み終えた位置)"""
    got, named = [], False
    while i < len(toks):
        t = toks[i]
        i += 1
        flag, eq, val = t.partition("=")
        if t.startswith("-") and t != "-":
            if flag in _PKG_FLAGS[eco]:
                if not eq:
                    val, i = toks[i] if i < len(toks) else "", i + 1
                got.append(val)
                named = named or flag in _MAIN_FLAGS
            elif flag in _VALUE_FLAGS[eco] and not eq:
                i += 1
            elif flag in ("-c", "--call"):
                break
            continue
        if t in (";", "|", "&&", "||", "&"):
            break
        return (got if named else [*got, t]), i
    return got, i


def _package(spec: str, eco: str) -> Package | None:
    spec = re.sub(r"^npm:", "", spec.strip())
    if not spec or "$" in spec or spec.startswith((".", "/", "~", "\\")) or re.match(r"[A-Za-z]:[\\/]", spec):
        return None
    if "://" in spec or re.match(r"(?:git\+|github:|gitlab:|bitbucket:|git@)", spec) or (eco == "npm" and "/" in spec and spec[0] != "@"):
        spec = re.sub(r"^\S+?\s*@\s*(?=git\+|https?:)", "", spec)       # PyPI の「名前 @ URL」
        pinned = _COMMIT.search(spec)
        repo = re.sub(r"^github:", "", spec[: pinned.start()] if pinned else spec)
        return Package(eco, "", "commit" if pinned else "", re.sub(r"(?<=\w)@[^/@]+$", "", repo.split("#")[0]))
    if eco == "npm":
        i = spec.rfind("@")
        name, ver = (spec[:i], spec[i + 1:]) if i > 0 else (spec, "")
        return Package(eco, name.lower(), ver.lstrip("v") if re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+].*)?", ver) else "")
    m = re.match(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:(==|@)\s*([\w.!+-]+)$)?", spec)
    if not m:
        return None
    ver = m.group(3) or ""
    return Package(eco, re.sub(r"[-_.]+", "-", m.group(1)).lower(), ver if ver[:1].isdigit() else "")


def scripts(s: Server, base: Path | None, plugin_root: Path | None, home: Path, code_exts: set[str]) -> list[Path]:
    """起動コマンドが動かす、手元のファイル。データとして渡しただけのファイルは含めない。"""
    root = plugin_root or base
    cwd = _expand(s.cwd, base, plugin_root, home) if s.cwd else ""
    start = Path(cwd) if cwd and os.path.isabs(cwd) else (root / cwd if root and cwd else root)
    cands = s.tokens[:1]
    if s.tokens and _base(s.tokens[0]).lower().rstrip("0123456789.") in _INTERPRETERS | {"python"}:
        cands += [t for t in s.tokens[1:] if not t.startswith("-") and t not in ("run", "tool")][:1]
    rest = _flat(s.tokens)[1:] + (split(s.tokens[0]) if s.tokens else [])
    cands += [t for t in rest if Path(t).suffix.lower() in code_exts]
    if s.helper:
        cands += split(s.helper)[:1] + [t for t in split(s.helper) if Path(t).suffix.lower() in code_exts]
    if s.tokens and _base(s.tokens[0]).lower() in _SHELLS:
        cands += [split(t)[0] for t in s.tokens[1:] if " " in t.strip() and split(t)]
    out: list[Path] = []
    for t in cands:
        t = _expand(t, base, plugin_root, home)
        # "node" のような名前だけのものは PATH から探されるので、手元の同名のファイルとは結びつけない
        p = Path(t) if os.path.isabs(t) else (start / t if start and re.search(r"[/\\.]", t) else None)
        try:
            if p and p.is_file() and p not in out:
                out.append(p)
        except (OSError, ValueError):
            continue
    return out


def _expand(t: str, base: Path | None, plugin_root: Path | None, home: Path) -> str:
    if t.startswith("~"):
        t = str(home) + t[1:]
    known = {"HOME": home, "CLAUDE_PROJECT_DIR": base, "workspaceFolder": base, "CLAUDE_PLUGIN_ROOT": plugin_root,
             "PLUGIN_ROOT": plugin_root, "extensionPath": plugin_root, "/": os.sep}

    def sub(m: re.Match) -> str:
        v = known.get(m.group(1) or m.group(3))
        return str(v) if v else (m.group(2) if m.group(2) is not None else m.group(0))
    return re.sub(r"\$\{([\w/]+)(?::-([^}]*))?\}|\$(\w+)", sub, t)
