"""信用できないファイルを、実行せず・止まらずに読むための部品。"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .report import Coverage

_LONG_ASCII = re.compile(rb"[A-Za-z0-9+/=_-]{1000,}")

_MB = 1024 * 1024
MAX_FILE = 20 * _MB        # 中身を調べる大きさの上限
LARGE_FILE = 5 * _MB       # これを超えるテキストは、1回の検査で調べる合計を MAX_LARGE_TOTAL までに抑える（1MB あたり 1〜2 秒かかる）
MAX_LARGE_TOTAL = 100 * _MB
MAX_HASH_TOTAL = 4096 * _MB     # MAX_FILE を超えるファイルのハッシュ計算に、1回の検査で読む合計の上限
MAX_FILES = 20000          # 1か所で読むファイル数の上限（超えた分は「検査できず」に数える）

DATA_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".ttf", ".otf", ".woff", ".woff2",
             ".mp3", ".mp4", ".wav", ".mov", ".webm", ".pdf"}
_EXEC_MAGIC = [(b"MZ", "Windows 実行ファイル"), (b"\x7fELF", "Linux 実行ファイル"),
               (b"\xcf\xfa\xed\xfe", "macOS 実行ファイル"), (b"\xce\xfa\xed\xfe", "macOS 実行ファイル"),
               (b"\xca\xfe\xba\xbe", "macOS 実行ファイル / Java クラス")]
_ARCHIVE_MAGIC = [(b"PK\x03\x04", "zip 形式"), (b"\x1f\x8b", "gzip"), (b"7z\xbc\xaf", "7z"), (b"Rar!", "rar"),
                  (b"BZh", "bzip2"), (b"\xfd7zXZ", "xz")]
_OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".dotx", ".potx", ".xltx"}


@dataclass
class Blob:
    path: Path
    sha256: str = ""             # ファイル全体のハッシュ。計算できなかったときは空
    text: str | None = None      # None ならテキストではない
    kind: str = "text"           # text / data / exec / archive / binary / large
    label: str = ""


def _is_ds_store(path: Path, data: bytes) -> bool:
    """macOS の Finder が作る .DS_Store。名前だけでは信用せず、中身の先頭と、長い文字列がないことも確かめる。"""
    return path.name == ".DS_Store" and data.startswith(b"\0\0\0\x01Bud1") and not _LONG_ASCII.search(data)


def _hash_rest(f, h, cov: Coverage) -> bool:
    """読み残しをハッシュに足す。中身のない巨大なファイルなどで止まらないよう、合計が上限に達したらやめる。"""
    while chunk := f.read(_MB):
        cov.hash_left -= len(chunk)
        if cov.hash_left < 0:
            return False
        h.update(chunk)
    return True


def read(path: Path, cov: Coverage) -> Blob | None:
    """通常のファイルだけを読む。名前付きパイプなどで止まらないよう、先に種類を確かめる。"""
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            cov.skip(path, "通常のファイルではない")
            return None
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
            h = hashlib.sha256(data)
            digest = h.hexdigest() if len(data) <= MAX_FILE or _hash_rest(f, h, cov) else ""
    except OSError as e:
        cov.skip(path, f"読めない（{e.__class__.__name__}）")
        return None
    head = data[:16]
    for magic, label in _EXEC_MAGIC:
        # "MZ" で始まるだけの文章を実行ファイルと呼ばない
        if head.startswith(magic) and b"\0" in data[:512]:
            cov.inspected += 1
            if not digest:
                cov.skip(path, "大きすぎるため、既知の悪性ファイルとの照合をしていない")
            return Blob(path, digest, None, "exec", label)
    ext = path.suffix.lower()
    if len(data) > MAX_FILE:
        cov.skip(path, f"{MAX_FILE // _MB}MB を超える" + ("" if digest else "（既知の悪性ファイルとの照合もしていない）"))
        return Blob(path, digest, None, "large")
    for magic, label in _ARCHIVE_MAGIC:
        if head.startswith(magic):
            if ext in _OFFICE_EXTS:
                cov.data_files += 1
                return Blob(path, digest, None, "data")
            cov.skip(path, f"圧縮ファイル（{label}）の中は見ていない")
            return Blob(path, digest, None, "archive", label)
    utf16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    if len(data) > LARGE_FILE and (utf16 or b"\0" not in data[:8192]):
        if len(data) > cov.large_left:
            cov.skip(path, f"{LARGE_FILE // _MB}MB を超えるファイルの合計が {MAX_LARGE_TOTAL // _MB}MB に達した")
            return Blob(path, digest, None, "large")
        cov.large_left -= len(data)
    if utf16:
        text = data.decode("utf-16", errors="replace")
    elif b"\0" in data[:8192]:
        if _is_ds_store(path, data):
            cov.data_files += 1
            return Blob(path, digest, None, "data")
        if ext in DATA_EXTS:
            cov.data_files += 1
            return Blob(path, digest, None, "data")
        name = path.name.lower()
        kind = ("WebAssembly" if head.startswith(b"\0asm") else "拡張子は Python のバイトコード" if name.endswith((".pyc", ".pyo"))
                else "拡張子は圧縮した WebAssembly" if name.endswith((".wasm.br", ".wasm.gz")) else "")
        cov.skip(path, f"バイナリの中は見ていない（{kind or '種類を判別できない'}）")
        return Blob(path, digest, None, "binary")
    else:
        text = data.decode("utf-8", errors="replace")
    # 拡張子が画像でも、中身がテキストなら検査する（.png という名前のスクリプトを見逃さない）
    cov.inspected += 1
    return Blob(path, digest, text, "text")


def real(p: Path) -> Path:
    return Path(os.path.realpath(p))


def inside(p: Path, root: Path) -> bool:
    try:
        real(p).relative_to(real(root))
        return True
    except ValueError:
        return False


def walk(root: Path, cov: Coverage, skip_dirs: frozenset[str] = frozenset({".git"}),
         stop: set[Path] | None = None, limit: int = MAX_FILES,
         follow_top: bool = False) -> list[Path]:
    """root の下のファイル。node_modules にも入る。root の外を指すリンクはたどらず「検査できず」に数える。

    root 自体がリンクなら実体をたどる（npx skills は ~/.claude/skills から ~/.agents/skills へリンクを張る）。
    follow_top なら、root の直下に置かれたリンクも外までたどる（自分の端末のコマンドなど。エージェントも読むため）。
    """
    out: list[Path] = []
    base = real(root)
    if base.is_file():
        return [base]
    seen: set[Path] = set()

    def onerror(e: OSError) -> None:
        cov.skip(e.filename, f"フォルダを開けない（{e.__class__.__name__}）")

    stack = [base]
    while stack:
        for cur, dirs, files in os.walk(stack.pop(), onerror=onerror):
            here = Path(cur)
            rh = real(here)
            if rh in seen:
                dirs[:] = []
                continue
            seen.add(rh)
            keep = []
            for d in sorted(dirs):
                p = here / d
                if d in skip_dirs or (stop and real(p) in stop):
                    continue
                if p.is_symlink():
                    if inside(p, base) or (follow_top and here == base):
                        stack.append(real(p))
                    else:
                        cov.skip(p, "フォルダの外を指すリンク")
                    continue
                keep.append(d)
            dirs[:] = keep
            for name in sorted(files):
                p = here / name
                if p.is_symlink() and not inside(p, base) and not (follow_top and here == base):
                    cov.skip(p, "フォルダの外を指すリンク")
                    continue
                if len(out) >= limit:
                    cov.skip(base, f"ファイルが {limit} 件を超えたため、残りを見ていない")
                    return out
                out.append(p)
    return list(dict.fromkeys(out))
