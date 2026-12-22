"""agent-files-audit の出力をターミナル風 SVG にする（README 用）。

usage: agent-files-audit scan X | python tools/render_terminal_svg.py "$ agent-files-audit scan X" > out.svg
"""
from __future__ import annotations

import html
import sys
import unicodedata

MAX_COLS = 96
CHAR_W = 8.4
LINE_H = 21
PAD_X = 22
TOP = 52

COLORS = {
    "[CRITICAL]": "#f87171",
    "[WARN]": "#fbbf24",
    "[OK]": "#4ade80",
    "[INFO]": "#38bdf8",
}


def width(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def clip(s: str) -> str:
    out, w = "", 0
    for c in s:
        cw = 2 if unicodedata.east_asian_width(c) in "WF" else 1
        if w + cw > MAX_COLS - 1:
            return out + "…"
        out += c
        w += cw
    return out


def render(prompt: str, lines: list[str]) -> str:
    rows = [("prompt", prompt)] + [("out", clip(l.rstrip())) for l in lines]
    W = int(PAD_X * 2 + MAX_COLS * CHAR_W)
    H = TOP + LINE_H * len(rows) + 18
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
        f'role="img" aria-label="{html.escape(prompt)}">',
        '<rect width="100%" height="100%" rx="10" fill="#0b1220" stroke="#1e293b"/>',
        '<circle cx="22" cy="20" r="6" fill="#ef4444"/><circle cx="42" cy="20" r="6" fill="#f59e0b"/>'
        '<circle cx="62" cy="20" r="6" fill="#22c55e"/>',
        '<g font-family="\'JetBrains Mono\',\'SFMono-Regular\',Menlo,Consolas,\'Noto Sans Mono CJK JP\','
        '\'Hiragino Sans\',monospace" font-size="14" xml:space="preserve">',
    ]
    y = TOP
    for kind, text in rows:
        if kind == "prompt":
            parts.append(f'<text x="{PAD_X}" y="{y}" fill="#94a3b8">{html.escape(text)}</text>')
        else:
            tag = next((t for t in COLORS if text.startswith(t)), None)
            if tag:
                rest = text[len(tag):]
                parts.append(
                    f'<text x="{PAD_X}" y="{y}"><tspan fill="{COLORS[tag]}" font-weight="700">'
                    f'{html.escape(tag)}</tspan><tspan fill="#e2e8f0">{html.escape(rest)}</tspan></text>')
            elif text.startswith("-- "):
                color = {"危険": "#f87171", "要確認": "#fbbf24", "検出なし": "#4ade80"}.get(text.split()[2], "#e2e8f0")
                parts.append(f'<text x="{PAD_X}" y="{y}" fill="{color}" font-weight="700">{html.escape(text)}</text>')
            elif text.startswith("=="):
                parts.append(f'<text x="{PAD_X}" y="{y}" fill="#a5f3fc">{html.escape(text)}</text>')
            else:
                indent = len(text) - len(text.lstrip())      # 先頭の空白は SVG で消えるので、位置で字下げする
                parts.append(f'<text x="{PAD_X + indent * CHAR_W:g}" y="{y}" fill="#94a3b8">{html.escape(text.strip())}</text>')
        y += LINE_H
    parts.append("</g></svg>")
    return "\n".join(parts)


if __name__ == "__main__":
    prompt = sys.argv[1] if len(sys.argv) > 1 else "$ agent-files-audit"
    sys.stdout.write(render(prompt, sys.stdin.read().splitlines()))
