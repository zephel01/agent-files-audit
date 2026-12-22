"""スクリプトの検査: 隠しコード（長い文字列を展開して、コードとして動かす）と、危険なコマンド。

個々の部品はどれも正規のコードに出てくる。3つが同じファイルに揃ったときだけ CRITICAL にする。
大きなまとめファイルでは無関係な部品どうしが揃うため、長い文字列が展開処理に渡っていなければ WARN に下げる。
  1. 長い Base64 / 16進の文字列
  2. それを展開・復号する処理
  3. 文字列をコードとして動かす処理
"""
from __future__ import annotations

import base64
import binascii
import re
from bisect import bisect_left
from dataclasses import dataclass, field

BLOB_MIN = 200
BUNDLE_MIN = 200_000       # これより大きいファイルは、多数の部品をまとめたものとして扱う
LINK_NEAR = 200
LINK_BACK = 4000
SPLIT_BLOB_MIN = 1000      # 別のファイルに分かれている場合は、偶然の一致を避けるため長いものだけを見る
_JOIN = re.compile(r"""(['"`])\s*(?:\+|,|\\?\r?\n)\s*(['"`])""")
_JOIN_PLUS = re.compile(r"""(['"`])\s*(?:\+|\\?\r?\n)\s*(['"`])""")       # カンマ以外
_JOIN_CALL = re.compile(r"""['"`]\s*,?\s*[\])]\s*\.\s*join\b""")
_BLOB = re.compile(r"(?:[A-Za-z0-9+/_-]{%d,}={0,2}|(?:\\x[0-9a-fA-F]{2}){%d,}|(?:0x[0-9a-fA-F]{1,2}\s*,\s*){%d,})"
                   % (BLOB_MIN, BLOB_MIN // 4, BLOB_MIN // 4))
_DECODE = re.compile(
    r"inflateRawSync|inflateSync|inflateRaw\b|gunzipSync|unzipSync|brotliDecompressSync|DecompressionStream"
    r"|['\"]base64(?:url)?['\"]|\batob\s*\(|fromCharCode|b64decode|b85decode|a85decode|unhexlify|bytes\.fromhex"
    r"|zlib\.decompress|lzma\.decompress|bz2\.decompress|marshal\.loads|FromBase64String|base64\s+(?:-d|-D|--decode)\b"
    r"|createDecipheriv|\bpako\b")
# 文字列をコードとして動かす処理。子プロセスの起動（正規のスクリプトで普通）は含めない
_DYNEXEC = re.compile(
    r"runIn(?:This|New)?Context|new\s+vm\.Script|\bvm\.Script\b|\bcompileFunction\s*\(|(?<![\w.$])eval\s*\(|\(0,\s*eval\)"
    r"|(?:globalThis|window|global)\s*(?:\.|\[\s*['\"])eval|\bnew\s+Function\s*\(|(?<![\w.$])Function\s*\(\s*['\"`\w]"
    r"|constructor\s*\(\s*['\"`]return|\._compile\s*\(|(?<![\w.])exec\s*\(|\bInvoke-Expression\b|\biex\b"
    r"|\|\s*(?:ba|z|da)?sh\b|data:text/javascript;base64|import\s*\(\s*['\"`]data:")
_FETCH = re.compile(
    r"\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|\baxios\b|XMLHttpRequest|\burlopen\s*\(|\brequests\.(?:get|post)\s*\("
    r"|\burllib\.request|DownloadString|Invoke-(?:WebRequest|RestMethod)|\b(?:iwr|irm)\s", re.I)
_PACKED = re.compile(r"inflate|gunzip|unzip|brotli|Decompress|decompress|Decipher|marshal|pako", re.I)
_DOWNLOADER = re.compile(r"curl|wget|certutil|bitsadmin|iwr|invoke-webrequest", re.I)
# lodash などにも同じ名前の関数があるため、Node の vm モジュールがあるときだけ数える（runInThisContext は常に数える）
_VM_ONLY = re.compile(r"runIn(?:New)?Context")
_VM_MODULE = re.compile(r"""['"`](?:node:)?vm['"`]|\bvm\s*\.""")
_HEX, _DIGIT, _UPPER, _LOWER = (re.compile(x) for x in (r"[0-9a-fA-F]+", r"[0-9]", r"[A-Z]", r"[a-z]"))
_COMMENT_LINE = re.compile(r"\s*(?://|#(?!!)|\*|--\s)")


def _is_table(s: str) -> bool:
    """\\x80\\x81\\x82… のように値が1ずつ増えるだけの文字コード表。符号化したコードはこの形にならない。"""
    v = [int(x, 16) for x in re.findall(r"(?:\\x|0x)([0-9a-fA-F]{1,2})", s)]
    return len(v) > 1 and sum(b - a == 1 for a, b in zip(v, v[1:])) >= 0.9 * (len(v) - 1)


def _is_phrase(s: str) -> bool:
    """単語を _ や - でつないだ長い名前（TypeScript のエラーメッセージの名前など）。Base64 では _ と - は数%しか出ない。"""
    return s.count("_") + s.count("-") >= 0.08 * len(s) and not _looks_encoded(s)


def _is_plain(s: str) -> bool:
    return _is_table(s) or _is_phrase(s)


def _looks_encoded(s: str) -> bool:
    """カンマ区切りの文字列をつないだものが、単語の一覧ではなく符号化されたデータに見えるか。

    Base64 には数字と大文字と小文字が混ざる。16進なら文字の種類が限られる。
    前後に単語を足して薄められないよう、BLOB_MIN 文字ずつ区切って見る。
    """
    for i in range(0, max(1, len(s) - BLOB_MIN + 1), BLOB_MIN // 4):
        w = s[i: i + BLOB_MIN]
        if _HEX.fullmatch(w):
            return True
        digit, up, low = len(_DIGIT.findall(w)), len(_UPPER.findall(w)), len(_LOWER.findall(w))
        if digit >= 0.08 * len(w) and up >= 0.2 * len(w) and low >= 0.2 * len(w):
            return True
    return False


def _blob_len(text: str, norm: str) -> tuple[int, int]:
    """(元の文章にある長い文字列, 分割をつないだ後の長い文字列) の長さ。"""
    raw = [m.group(0) for m in _BLOB.finditer(text) if not _is_plain(m.group(0))]
    best = max((len(b) for b in raw), default=0)
    if norm == text:
        return best, best
    # + や改行でつないだものは、そのまま数える
    plus = _unescape(_join(text, _JOIN_PLUS))
    joined = max([best] + [len(m.group(0)) for m in _BLOB.finditer(plus) if not _is_plain(m.group(0))])
    # カンマで並べたものは、単語の一覧（環境変数名など）を除く
    for m in _BLOB.finditer(norm):
        b = m.group(0)
        if len(b) <= joined or _is_plain(b):
            continue
        if _JOIN_CALL.match(norm, m.end()) or ".join(" in norm[max(0, m.start() - 12): m.start()] or _looks_encoded(b):
            joined = len(b)
    return best, joined


def _join(text: str, rx: re.Pattern) -> str:
    prev = None
    for _ in range(3):
        if text == prev:
            break
        prev = text
        text = rx.sub(lambda m: "" if m.group(1) == m.group(2) else m.group(0), text)
    return text


def _unescape(text: str) -> str:
    return re.sub(r"\\(?:x([2-7][0-9a-fA-F])|u00([2-7][0-9a-fA-F]))", lambda m: chr(int(m.group(1) or m.group(2), 16)), text)


def normalize(text: str) -> str:
    """文字列の分割（'infl' + 'ate' や ['ab','cd'].join('')）をつなぎ、\\x41 / \\u0041 を戻す。"""
    return _unescape(_join(text, _JOIN))


@dataclass
class CodeSignals:
    path: str
    blob: int = 0
    decode: list[str] = field(default_factory=list)
    dynexec: list[str] = field(default_factory=list)
    fetch: list[str] = field(default_factory=list)
    bundle: bool = False        # 大きなまとめファイルで、長い文字列と展開処理のつながりが見つからない
    split: bool = False         # 分割をつないで初めて見つかった部品がある

    @property
    def packed(self) -> bool:
        """Base64 だけでなく、圧縮や暗号化を戻している。"""
        return any(_PACKED.search(d) for d in self.decode)


def signals(path: str, text: str) -> CodeSignals:
    sig = CodeSignals(path)
    norm = normalize(text)
    raw_blob, sig.blob = _blob_len(text, norm)
    has_vm = bool(_VM_MODULE.search(text) or _VM_MODULE.search(norm))
    for rx, name in ((_DECODE, "decode"), (_DYNEXEC, "dynexec"), (_FETCH, "fetch")):
        if name == "fetch" and not sig.dynexec:       # 実行する処理と揃ったときだけ使う。大きなファイルで遅いので省く
            continue
        raw = {m.group(0).strip()[:40] for m in rx.finditer(text)}
        allhit = raw if norm == text else raw | {m.group(0).strip()[:40] for m in rx.finditer(norm)}
        if name == "dynexec" and not has_vm:
            allhit = {h for h in allhit if not _VM_ONLY.fullmatch(h)}
            raw &= allhit
        setattr(sig, name, sorted(allhit)[:5])
        if allhit and not raw:
            sig.split = True
    if sig.blob >= BLOB_MIN and raw_blob < BLOB_MIN:
        sig.split = True
    if sig.blob >= BLOB_MIN and sig.decode and sig.dynexec and len(text) >= BUNDLE_MIN:
        sig.bundle = not (_linked(text) or _linked(norm, joined=True))
    return sig


_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_WASM = ("AGFzbQEAAAA", "0061736d01000000")      # Base64 / 16進にした WebAssembly の先頭
_ASSIGNED = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)['\"]?\s*(?:=(?![=>])|:)\s*(?:[\w.$]+\s*\(\s*)?[\[(]*\s*(?=['\"`])")


def _linked(text: str, joined: bool = False) -> bool:
    """長い文字列が、展開処理のすぐ近くにあるか、代入先の変数が展開処理の近くで使われている。"""
    dec = [m.start() for m in _DECODE.finditer(text)]
    if not dec:
        return False

    def near(a: int, b: int) -> bool:
        # 長い文字列の中に、たまたま展開処理と同じ語が含まれる場合は数えない
        i, j = bisect_left(dec, a - LINK_NEAR), bisect_left(dec, b)
        return (i < len(dec) and dec[i] < a) or (j < len(dec) and dec[j] <= b + LINK_NEAR)

    names: set[str] = set()
    for m in _BLOB.finditer(text):
        s = m.group(0)
        # WebAssembly の部品は展開してもスクリプトにならない。つないだ後の文字列は、単語の一覧を除く
        if _is_plain(s) or s.startswith(_WASM) or (joined and not _looks_encoded(s)):
            continue
        if near(m.start(), m.end()):
            return True
        # 配列の途中に置かれることもあるので、少し前までさかのぼって、最後の代入先を取る
        a = _ASSIGNED.findall(text, max(0, m.start() - LINK_BACK), m.start() + 1)
        if a:
            names.add(a[-1])
    if not names:
        return False
    # 展開処理の周りだけを、重ならないように見る（ファイル全体を変数ごとに調べると遅い）
    end = 0
    for d in dec:
        a, b = max(end, d - LINK_NEAR), d + LINK_NEAR
        # 区切りで変数名が切れないよう、少し手前から読む
        if any(w in names for w in _WORD.findall(text, max(0, a - 40), b)):
            return True
        end = b
    return False


@dataclass(frozen=True)
class Pattern:
    id: str
    severity: str
    rx: re.Pattern
    desc: str
    before: re.Pattern | None = None     # 同じ行の、一致した所より前に必要なもの


def _p(i: str, sev: str, rx: str, desc: str, before: str = "") -> Pattern:
    return Pattern(i, sev, re.compile(rx, re.I), desc, re.compile(before, re.I) if before else None)


# hf-model-audit の COMMAND_PATTERNS から。スキルでは普通に出てくるもの（sudo、URL、osascript など）は外した
COMMANDS: list[Pattern] = [
    _p("ps.bypass", "WARN", r"-(ep|exec|executionpolicy)\s+(bypass|unrestricted)", "PowerShell の実行ポリシーを回避"),
    _p("ps.hidden", "CRITICAL", r"-(w|win|window|windowstyle)\s+hid(den)?\b", "PowerShell を画面に出さずに実行"),
    _p("ps.encoded", "CRITICAL",
       r"((powershell|pwsh)(\.exe)?\b[^\n]{0,200}\s-(e|ec|en|enc|enco|encodedcommand)|-encodedcommand)\s+(?![/.~-])[A-Za-z0-9+/]{20,}={0,2}",
       "エンコード済みの PowerShell"),
    _p("sh.b64exec", "CRITICAL", r"base64\s+(-d|-D|--decode)\b[^\n|]{0,120}\|\s*(sudo\s+)?(ba|z|da)?sh\b",
       "Base64 を戻してシェルで実行"),
    _p("sh.revshell", "CRITICAL",
       r"/dev/tcp/[\w.\-]+/\d+|\bnc(at)?\s+(-\w+\s+)*-[ce]\s|\bmkfifo\b[^\n]{0,120}\bnc(at)?\b|\bsocat\b[^\n]{0,80}exec:",
       "リバースシェル（外部からの遠隔操作）"),
    _p("sh.pipe", "WARN", r"\|\s*(sudo\s+)?(ba|z|da)?sh\b", "ダウンロードしてそのままシェルで実行",
       before=r"\b(curl|wget)\s[^|]*$"),
    _p("win.dl_exec", "CRITICAL",
       r"(>\s{0,9}|\s-o\s{1,9}|--output\s{1,9}|-outfile\s{1,9})['\"]?[\w.:\\/%~$-]{0,200}\.(exe|scr|dll|bat|cmd|msi|vbs)\b",
       "Windows の実行ファイルをダウンロード", before=r"\b(curl|wget|certutil|bitsadmin|iwr|invoke-webrequest)\b"),
    _p("win.lolbin", "CRITICAL", r"\b(certutil\s+-urlcache|bitsadmin\s+/transfer|mshta\s+(https?|javascript|vbscript):|regsvr32\s+/s\s+/n)",
       "Windows の標準コマンドの悪用"),
    _p("mac.quarantine", "WARN", r"\bxattr\s+-\w*d\w*\s+com\.apple\.quarantine", "macOS の隔離属性を外す"),
    _p("mac.keychain", "WARN", r"\bsecurity\s+(dump-keychain|find-generic-password|find-internet-password)\b", "macOS のキーチェーンを読む"),
    _p("unix.preload", "WARN", r"\bLD_PRELOAD=|/etc/ld\.so\.preload|\bDYLD_INSERT_LIBRARIES=", "ライブラリの差し込み"),
    _p("unix.rc_append", "WARN", r">>\s*['\"]?(~|\$HOME|\$\{HOME\})/\.(bashrc|zshrc|bash_profile|zprofile|zshenv|profile)\b",
       "シェルの起動ファイルに追記"),
    _p("secret.path", "WARN",
       r"\.ssh/id_[a-z0-9]+\b|\.aws/credentials|\.config/gh/hosts\.yml|\.docker/config\.json|\.netrc\b|\bLogin Data\b",
       "認証情報のファイルに触れている"),
    _p("agent.bypass", "WARN", r"--dangerously-skip-permissions|--dangerously-bypass-approvals|\bbypassPermissions\b|--yolo\b",
       "エージェントの確認を外す指定"),
]


@dataclass
class Hit:
    pattern: Pattern
    line: int
    snippet: str
    severity: str = ""
    decoded: str = ""       # エンコード済みの PowerShell を戻したもの


# 戻した中身にこれらがあれば、エンコード済みの PowerShell を CRITICAL のままにする
_PS_RISK = re.compile(
    r"https?:|ftp:|\\\\\w|\b(?:iex|iwr|irm|curl|wget|saps|start|certutil|bitsadmin|mshta|rundll32|regsvr32|schtasks|(?<!\.)cmd|pwsh|powershell)\b"
    r"|Invoke-|Start-|New-Object|Add-Type|Download|WebClient|Net\.|Sockets|Reflection|FromBase64|Convert\]|\[char|-join|-bxor"
    r"|Hidden|EncodedCommand|Compression|MemoryStream|Set-MpPreference|Add-MpPreference|Register-|New-Service|HK(?:CU|LM)|\.exe\b|\.dll\b"
    r"|Get-Credential|Get-Clipboard|\$env:(?:TEMP|TMP|APPDATA|LOCALAPPDATA|PUBLIC)|Get-Content|\bgc\b|\bcat\b|\[scriptblock\]|`", re.I)
_PS_PAYLOAD = re.compile(r"\s([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")


def decode_powershell(command: str) -> str:
    """-EncodedCommand の中身（UTF-16LE の Base64）を戻す。戻せなければ空。実行はしない。"""
    m = _PS_PAYLOAD.search(command)
    if not m:
        return ""
    try:
        s = base64.b64decode(m.group(1), validate=True).decode("utf-16-le")
    except (binascii.Error, ValueError):
        return ""
    # 別の方式のデータを無理に読んだものは、読めたことにしない
    return s if s and sum(c.isascii() and (c.isprintable() or c in "\r\n\t") for c in s) >= 0.95 * len(s) else ""


MAX_MENTIONS = 1000
# 認証情報のファイルに実際に触れている形。名前だけなら、除外の一覧や説明文にも出てくる
_ACCESS = re.compile(
    r"\b(?:cat|cp|mv|scp|rsync|curl|wget|tar|zip|base64|open|type|gc)\b\s*\(?|readFile|createReadStream|copyFile|read_text|read_bytes|Get-Content|Copy-Item"
    r"|~[/\\]|\$\{?HOME|homedir|expanduser|Path\.home|USERPROFILE|APPDATA|/(?:Users|home|root)/|\bjoin\s*\(|\bresolve\s*\(|upload|exfil", re.I)
_ANY_NET = re.compile(r"\b(?:curl|wget|nc|scp|rsync|socket|requests|httpx|aiohttp|urllib|http\.client|net\.connect|WebSocket|sendBeacon|dgram)\b", re.I)
# よく知られた導入スクリプトを、文章の中で「Try `curl … | sh`」と案内する形
_INSTALL_HINT = re.compile(
    r"\b(?:try|run|use|using|with|via|or|install|installed)\s*:?\s`curl\s+(?:-[a-zA-Z]+\s+)*https://"
    r"(?:astral\.sh/uv/install\.sh|bun\.(?:sh|com)/install|deno\.land/install\.sh|sh\.rustup\.rs|get\.docker\.com|claude\.ai/install\.sh)/?"
    r"\s*\|\s*(?:ba|z|da)?sh`", re.I)


def _mention_only(p: Pattern, text: str, m: re.Match) -> bool | None:
    """実行や読み取りではなく、名前や案内として書かれているだけか。None なら、通信の有無で決める。"""
    if p.id == "secret.path":
        if _ACCESS.search(text, max(0, m.start() - 120), min(len(text), m.end() + 120)):
            return False
        a, b = text[max(0, m.start() - 1): m.start()], text[m.end(): m.end() + 1]
        # ".netrc" のように文字列そのものなら、離れた所で読むのに使われるかもしれない
        return None if a and a in "'\"`" and a == b else True
    if p.id == "sh.pipe":
        return any(h.start() <= m.start() < h.end() for h in _INSTALL_HINT.finditer(text, max(0, m.start() - 200), min(len(text), m.end() + 2)))
    return False


def scan_commands(text: str, code: bool = False) -> list[Hit]:
    """code=True のときは、コメントだけの行を飛ばし、名前や案内だけのものを INFO に下げる（動かないため）。"""
    out: list[Hit] = []
    # before を持つパターンはどれもダウンロードの語が要る。その近くだけを詳しく調べる
    dl = [m.start() for m in _DOWNLOADER.finditer(text)]
    net: bool | None = None
    for p in COMMANDS:
        if p.before and not dl:
            continue
        pos, weak = 0, None
        tries = MAX_MENTIONS
        line, mark = 0, 0        # 今の行の先頭と、改行を探し終えた位置（何度も先頭から探し直さない）
        while m := p.rx.search(text, pos):
            # 1行が極端に長いファイルでも遅くならないよう、行全体を切り出す前に近くだけを見る
            if p.before:
                k = bisect_left(dl, m.start() - 260)
                if k == len(dl):
                    break
                if dl[k] >= m.start():       # 近くにない。次の語まで飛ばす
                    pos = max(m.end(), dl[k])
                    continue
            near = text[max(0, m.start() - 260): m.start()].rsplit("\n", 1)[-1]
            if p.before and not p.before.search(near):
                pos = m.end()
                continue
            nl = text.rfind("\n", mark, m.start())
            line, mark = nl + 1 if nl != -1 else line, m.start()
            s = line
            if code and _COMMENT_LINE.match(text, s, m.start() + 1):
                e = text.find("\n", m.end())
                if e == -1:
                    break
                pos = e
                continue
            off = max(s, m.start() - 60)
            snippet = text[off: off + 180].split("\n", 1)[0]
            only = _mention_only(p, text, m) if code and tries > 0 else False      # 大量に並べて時間を使わせるものは、下げない
            tries -= 1
            if only is None:
                if net is None:
                    net = bool(_ANY_NET.search(text) or _FETCH.search(text))
                only = not net
            if only:                # ほかの場所に本物があるかもしれないので、続けて探す
                weak = weak or Hit(p, text.count("\n", 0, m.start()) + 1, snippet, "INFO")
                pos = m.end()
                continue
            hit = Hit(p, text.count("\n", 0, m.start()) + 1, snippet, p.severity)
            if p.id == "ps.encoded":
                e = text.find("\n", m.end())
                hit.decoded = decode_powershell(text[m.start(): e if e != -1 else len(text)][:40000])
                if hit.decoded and not _PS_RISK.search(hit.decoded):
                    hit.severity = "WARN"
            out.append(hit)
            weak = None
            break       # 1ファイルにつき、同じ種類は最初の1か所
        if weak:
            out.append(weak)
    return out
