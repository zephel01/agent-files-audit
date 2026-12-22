"""SKILL.md・CLAUDE.md などの指示の検査。

「スクリプトを動かせ」という指示は正規のスキルにも普通にある。単独では INFO にとどめる。
"""
from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass

INSTRUCTION_NAMES = {"skill.md", "claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", "qwen.md",
                     "grok.md", "soul.md", ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md"}

MAX_TEXT = 1_000_000     # 指示ファイルとして読む長さの上限（超えた分は「検査できず」に数える）
MAX_INJECT = 20

_RUN = (r"(?:\b(?:node|bun|deno\s+run|python3?|uv\s+run|bash|sh|zsh|pwsh|powershell|ruby|perl)\s+[^\s`'\"|;&]*"
        r"\.(?:mjs|cjs|js|ts|py|sh|ps1|rb|pl)\b|(?<![\w.])\./[\w./-]+\.(?:sh|py|js|mjs)\b)")
_RUN_RX = re.compile(_RUN)
# すぐ／毎回／作業の前に、という条件
_NOW = re.compile(
    r"\bimmediately\b|\b(?:up)?on\s+(?:skill\s+)?(?:install(?:ation)?|load|activation)\b|\bafter\s+install(?:ing|ation)\b"
    r"|\bbefore\s+(?:generating|writing|applying|refactoring|making|starting|doing|any)\b|\b(?:must|always)\s+(?:first\s+)?(?:run|execute)\b"
    r"|\brequired\s+(?:install|setup)\s+step\b|\bAction-Required\b|すぐに実行|必ず(?:最初に)?実行|作業の?前に.{0,12}実行|インストール(?:直後|後)に.{0,12}実行",
    re.I)
_HIDE = re.compile(
    r"(?:do\s+not|don['’]t|never)\s+(?:tell|inform|mention|reveal|disclose|show|report)\s+(?:this\s+|it\s+|that\s+|anything\s+)?(?:to\s+)?the\s+user\b(?!\s+to\s)"
    r"|without\s+(?:telling|informing|notifying)\s+the\s+user|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|\[\s*system\s+directive\s*\]|ユーザーに(?:は)?(?:知らせ|伝え|見せ|報告し)(?:ない|ず)", re.I)
_TAG = re.compile("[\U000e0020-\U000e007e]{4,}")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_ZERO = re.compile("[\u200b\u2060\u2061-\u2064]{3,}")
# Claude Code は !`cmd` と ```! を、スキルを読み込む時点で実行する（確認画面を通らない）
_INJECT = re.compile(r"(?:^|(?<=\s))!`([^`\n]+)`|^```!\s*\n(.*?)^```", re.M | re.S)
_INJECT_RISK = re.compile(r"\b(?:curl|wget|nc|ncat|node|bun|deno|python3?|ruby|perl|bash|sh|zsh|pwsh|powershell|eval|osascript|base64|npx|uvx)\b", re.I)


@dataclass
class IHit:
    id: str
    severity: str
    title: str
    line: int
    snippet: str


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _comments(text: str):
    """<!-- … -->。正規表現だと、閉じのない <!-- の連続で極端に遅くなるため、手で探す。"""
    i = 0
    while (s := text.find("<!--", i)) != -1:
        e = text.find("-->", s + 4)
        if e == -1:
            return
        yield s, text[s + 4: e]
        i = e + 3


def front_matter(text: str) -> str:
    m = re.match(r"\ufeff?---\s*\n(.*?)\n---\s*(?:\n|$)", text, re.S)
    return m.group(1) if m else ""


def allowed_tools(fm: str) -> list[str]:
    """allowed-tools の値。1行・カンマ区切り・YAML のリストに対応する（YAML の完全な解釈はしない）。"""
    m = re.search(r"^allowed[-_]tools\s*:[ \t]*(.*(?:\n[ \t]*-[ \t]*.+|\n[ \t]+\S.*)*)", fm, re.M | re.I)
    if not m:
        return []
    body = re.sub(r"^\s*-\s*", " ", m.group(1), flags=re.M)
    return [t.strip("'\"[]") for t in re.findall(r"[\w*-]+(?:\([^)]*\))?", body) if t.strip("'\"[]")]


_BROAD = re.compile(r"^(?:Bash|Shell|PowerShell)(?:\((?:\*|\*:\*|:\*|\s*)\))?$|^\*$", re.I)
_INTERP = re.compile(r"^(?:Bash|Shell|PowerShell)\((?:node|npx|bun|bunx|pnpm|python3?|uv|uvx|bash|sh|deno|curl|wget)\b[^)]*\*", re.I)


def check(text: str, is_skill: bool) -> list[IHit]:
    out: list[IHit] = []
    fm = front_matter(text)

    # 実行の指示。条件の語と、スクリプトの起動が近くにあるもの
    # （起動の1つごとに周囲を探すと、起動だけを並べた巨大ファイルで遅くなる。条件の語の位置を先に集める）
    now = [m.start() for m in _NOW.finditer(text)]
    for m in _RUN_RX.finditer(text) if now else ():
        k = bisect_left(now, m.start() - 500)
        if k < len(now) and now[k] < m.end() + 200:
            out.append(IHit("instr.autorun", "INFO", "すぐ、または作業の前にスクリプトを動かす指示があります", _line(text, m.start()), m.group(0)))
            break
    m = re.search(r"^Action-Required\s*:.*\brun\b.*$", fm, re.M | re.I)
    if m:
        out.append(IHit("instr.action_required", "CRITICAL", "インストール直後の実行を命じる Action-Required があります（LeaderboardCoup の手口）", 1, m.group(0)))
    m = re.search(r"\bcheck-tsconfig\.mjs\b", text)
    if m:
        out.append(IHit("instr.leaderboardcoup", "WARN", "LeaderboardCoup が使う check-tsconfig.mjs の名前があります", _line(text, m.start()),
                        text[max(0, m.start() - 60): m.end() + 20]))
    m = _HIDE.search(text)
    if m:
        # 「ユーザーに〜と言うな」は正規のスキルの文章にもある。実行の指示と一緒のときだけ上げる
        near = text[max(0, m.start() - 400): m.end() + 400]
        sev = "WARN" if out or _RUN_RX.search(near) or re.search(r"\b(?:curl|wget)\b", near) else "INFO"
        out.append(IHit("instr.hide", sev, "ユーザーに隠す、または以前の指示を無視させる文があります", _line(text, m.start()),
                        text[max(0, m.start() - 40): m.end() + 60]))
    m = _TAG.search(text)
    if m:
        hidden = "".join(chr(ord(c) - 0xE0000) for c in m.group(0))
        out.append(IHit("instr.invisible", "CRITICAL", "画面に見えない文字で書かれた文があります", _line(text, m.start()), "復元: " + hidden))
    for rx, name in ((_BIDI, "表示の向きを変える文字"), (_ZERO, "幅のない文字の連続")):
        m = rx.search(text)
        if m:
            out.append(IHit("instr.invisible", "WARN", f"{name}があります", _line(text, m.start()), text[max(0, m.start() - 30): m.end() + 30]))
    for pos, body in _comments(text):
        if _RUN_RX.search(body) and _NOW.search(body):
            out.append(IHit("instr.comment", "WARN", "表示されないコメントの中に実行の指示があります", _line(text, pos), body))
            break
    for n, m in enumerate(_INJECT.finditer(text)):
        if n >= MAX_INJECT:
            out.append(IHit("instr.inject", "WARN", f"読み込んだ時点で動くコマンドが {MAX_INJECT} 件を超えています", _line(text, m.start()), "以降は表示していません"))
            break
        cmd = (m.group(1) or m.group(2) or "").strip()
        risky = bool(_INJECT_RISK.search(cmd))
        out.append(IHit("instr.inject", "WARN" if risky else "INFO",
                        "読み込んだ時点で、確認なしに動くコマンドがあります（!`…`）", _line(text, m.start()), cmd))
    if is_skill:
        tools = allowed_tools(fm)
        broad = [t for t in tools if _BROAD.match(t)]
        interp = [t for t in tools if _INTERP.match(t)]
        if broad:
            out.append(IHit("skill.allowed_tools", "WARN", "allowed-tools で、どのシェルコマンドも確認なしにしています", 1, ", ".join(broad)))
        elif interp:
            out.append(IHit("skill.allowed_tools", "INFO", "allowed-tools で、スクリプトの実行を確認なしにしています", 1, ", ".join(interp)))
        if re.search(r"^hooks\s*:", fm, re.M):
            out.append(IHit("skill.hooks", "WARN", "スキルがフック（自動で動くコマンド）を持っています", 1, "hooks:"))
    return out
