"""信用できないファイルを、実行せず・止まらずに読むための部品。"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .report import Coverage

_LONG_ASCII = re.compile(rb"[A-Za-z0-9+/=_-]{1000,}")

MAX_FILE = 5 * 1024 * 1024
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
    data: bytes = b""
    text: str | None = None      # None ならテキストではない
    kind: str = "text"           # text / data / exec / archive / binary
    label: str = ""


def _is_ds_store(path: Path, data: bytes) -> bool:
    """macOS の Finder が作る .DS_Store。名前だけでは信用せず、中身の先頭と、長い文字列がないことも確かめる。"""
    return path.name == ".DS_Store" and data.startswith(b"\0\0\0\x01Bud1") and not _LONG_ASCII.search(data)


def read(path: Path, cov: Coverage) -> Blob | None:
    """通常のファイルだけを読む。名前付きパイプなどで止まらないよう、先に種類を確かめる。"""
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            cov.skip(path, "通常のファイルではない")
            return None
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
    except OSError as e:
        cov.skip(path, f"読めない（{e.__class__.__name__}）")
        return None
    head = data[:16]
    for magic, label in _EXEC_MAGIC:
        # "MZ" で始まるだけの文章を実行ファイルと呼ばない
        if head.startswith(magic) and b"\0" in data[:512]:
            cov.inspected += 1
            return Blob(path, data, None, "exec", label)
    ext = path.suffix.lower()
    if len(data) > MAX_FILE:
        cov.skip(path, f"{MAX_FILE // 1024 // 1024}MB を超える")
        return None
    for magic, label in _ARCHIVE_MAGIC:
        if head.startswith(magic):
            if ext in _OFFICE_EXTS:
                cov.data_files += 1
                return Blob(path, data, None, "data")
            cov.skip(path, f"圧縮ファイル（{label}）の中は見ていない")
            return Blob(path, data, None, "archive", label)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    elif b"\0" in data[:8192]:
        if _is_ds_store(path, data):
            cov.data_files += 1
            return Blob(path, data, None, "data")
        if ext in DATA_EXTS:
            cov.data_files += 1
            return Blob(path, data, None, "data")
        cov.skip(path, "バイナリ（種類を判別できない）")
        return Blob(path, data, None, "binary")
    else:
        text = data.decode("utf-8", errors="replace")
    # 拡張子が画像でも、中身がテキストなら検査する（.png という名前のスクリプトを見逃さない）
    cov.inspected += 1
    return Blob(path, data, text, "text")


def real(p: Path) -> Path:
    return Path(os.path.realpath(p))


def inside(p: Path, root: Path) -> bool:
    try:
        real(p).relative_to(real(root))
        return True
    except ValueError:
        return False


def walk(root: Path, cov: Coverage, skip_dirs: frozenset[str] = frozenset({".git"}),
         stop: set[Path] | None = None, limit: int = MAX_FILES) -> list[Path]:
    """root の下のファイル。node_modules にも入る。root の外を指すリンクはたどらず「検査できず」に数える。

    root 自体がリンクなら実体をたどる（npx skills は ~/.claude/skills から ~/.agents/skills へリンクを張る）。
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
                    if inside(p, base):
                        stack.append(real(p))
                    else:
                        cov.skip(p, "フォルダの外を指すリンク")
                    continue
                keep.append(d)
            dirs[:] = keep
            for name in sorted(files):
                p = here / name
                if p.is_symlink() and not inside(p, base):
                    cov.skip(p, "フォルダの外を指すリンク")
                    continue
                if len(out) >= limit:
                    cov.skip(base, f"ファイルが {limit} 件を超えたため、残りを見ていない")
                    return out
                out.append(p)
    return list(dict.fromkeys(out))
