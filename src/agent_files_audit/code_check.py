"""スクリプトの検査: 隠しコード（長い文字列を展開して、コードとして動かす）と、危険なコマンド。

個々の部品はどれも正規のコードに出てくる。3つが同じスキルに揃ったときだけ CRITICAL にする。
  1. 長い Base64 / 16進の文字列
  2. それを展開・復号する処理
  3. 文字列をコードとして動かす処理
"""
from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass, field

BLOB_MIN = 200
SPLIT_BLOB_MIN = 1000      # 別のファイルに分かれている場合は、偶然の一致を避けるため長いものだけを見る
_JOIN = re.compile(r"""(['"`])\s*(?:\+|,|\\?\r?\n)\s*(['"`])""")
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
_COMMENT_LINE = re.compile(r"\s*(?://|#(?!!)|\*|--\s)")


def normalize(text: str) -> str:
    """文字列の分割（'infl' + 'ate' や ['ab','cd'].join('')）をつなぎ、\\x41 / \\u0041 を戻す。"""
    prev = None
    for _ in range(3):
        if text == prev:
            break
        prev = text
        text = _JOIN.sub(lambda m: "" if m.group(1) == m.group(2) else m.group(0), text)
    return re.sub(r"\\(?:x([2-7][0-9a-fA-F])|u00([2-7][0-9a-fA-F]))", lambda m: chr(int(m.group(1) or m.group(2), 16)), text)


@dataclass
class CodeSignals:
    path: str
    blob: int = 0
    decode: list[str] = field(default_factory=list)
    dynexec: list[str] = field(default_factory=list)
    fetch: list[str] = field(default_factory=list)
    split: bool = False         # 分割をつないで初めて見つかった部品がある

    @property
    def packed(self) -> bool:
        """Base64 だけでなく、圧縮や暗号化を戻している。"""
        return any(_PACKED.search(d) for d in self.decode)


def signals(path: str, text: str) -> CodeSignals:
    sig = CodeSignals(path)
    raw_blob = max((len(m.group(0)) for m in _BLOB.finditer(text)), default=0)
    norm = normalize(text)
    sig.blob = max([raw_blob] + [len(m.group(0)) for m in _BLOB.finditer(norm)])
    for rx, name in ((_DECODE, "decode"), (_DYNEXEC, "dynexec"), (_FETCH, "fetch")):
        raw = {m.group(0).strip()[:40] for m in rx.finditer(text)}
        allhit = raw | {m.group(0).strip()[:40] for m in rx.finditer(norm)}
        setattr(sig, name, sorted(allhit)[:5])
        if allhit and not raw:
            sig.split = True
    if sig.blob >= BLOB_MIN and raw_blob < BLOB_MIN:
        sig.split = True
    return sig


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


def scan_commands(text: str, code: bool = False) -> list[Hit]:
    """code=True のときは、コメントだけの行を飛ばす（動かないため）。"""
    out: list[Hit] = []
    # before を持つパターンはどれもダウンロードの語が要る。その近くだけを詳しく調べる
    dl = [m.start() for m in _DOWNLOADER.finditer(text)]
    for p in COMMANDS:
        if p.before and not dl:
            continue
        pos = 0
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
            s = text.rfind("\n", 0, m.start()) + 1
            if code and _COMMENT_LINE.match(text, s, m.start() + 1):
                e = text.find("\n", m.end())
                if e == -1:
                    break
                pos = e
                continue
            off = max(s, m.start() - 60)
            snippet = text[off: off + 180].split("\n", 1)[0]
            out.append(Hit(p, text.count("\n", 0, m.start()) + 1, snippet))
            break       # 1ファイルにつき、同じ種類は最初の1か所
    return out
