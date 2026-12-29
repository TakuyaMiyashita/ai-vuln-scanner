"""入力の列挙。対象は信頼しないので、ルートの外は読まず、上限で必ず止める。"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from .errors import InputError

MAX_FILES = 200
MAX_BYTES = 2_000_000

LANGUAGES = {
    ".py": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript",
    ".go": "go", ".java": "java", ".kt": "kotlin", ".rb": "ruby", ".php": "php",
    ".rs": "rust", ".cs": "csharp", ".scala": "scala", ".swift": "swift",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
    ".sh": "shell", ".pl": "perl", ".lua": "lua",
}

EXCLUDED_DIRS = frozenset({
    "node_modules", "vendor", "dist", "build", "__pycache__", "venv", ".venv",
    ".git", ".hg", ".svn", ".tox", ".nox", ".mypy_cache", ".vulnverify",
})
TEST_DIRS = frozenset({"test", "tests", "__tests__"})
GENERATED_SUFFIXES = (".min.js", ".min.mjs", ".min.cjs")


@dataclass(frozen=True)
class SourceFile:
    path: Path      # 解決済みの絶対パス
    rel: str        # ルートからの相対パス(/ 区切り)
    language: str
    size: int


@dataclass
class Inventory:
    root: Path
    files: list[SourceFile] = field(default_factory=list)
    excluded_dirs: list[str] = field(default_factory=list)
    skipped_links: list[str] = field(default_factory=list)
    other_files: int = 0    # 対象外にしたファイル(拡張子、言語、生成物、--include)

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)


def _raise(error: OSError):
    # 読めないディレクトリを黙って飛ばすと「候補0」が「問題なし」に見える
    raise InputError(f"ディレクトリを読めない: {error.filename}: {error.strerror}")


def collect(target: Path, *, lang: str = "auto", include: list[str] | None = None,
            include_tests: bool = False, max_files: int = MAX_FILES,
            max_bytes: int = MAX_BYTES) -> Inventory:
    """スキャン対象のソースファイルを列挙する。上限を超えたら InputError。"""
    if lang != "auto" and lang not in LANGUAGES.values():
        raise InputError(f"未知の言語: {lang}({', '.join(sorted(set(LANGUAGES.values())))})")
    try:
        real = target.resolve(strict=True)
    except (OSError, RuntimeError) as e:
        raise InputError(f"スキャン対象を開けない: {target}") from e

    excluded = EXCLUDED_DIRS if include_tests else EXCLUDED_DIRS | TEST_DIRS
    inv = Inventory(real if real.is_dir() else real.parent)
    total = 0
    seen: set[Path] = set()

    def add(path: Path, rel: str):
        nonlocal total
        try:
            st = path.stat()
        except OSError as e:
            raise InputError(f"ファイルを読めない: {rel}: {e.strerror}") from e
        language = LANGUAGES.get(Path(rel).suffix.lower())
        if (not stat.S_ISREG(st.st_mode) or language is None
                or lang not in ("auto", language)
                or rel.lower().endswith(GENERATED_SUFFIXES)
                or (include and not any(fnmatchcase(rel, p) for p in include))):
            inv.other_files += 1
            return
        if path in seen:
            return
        seen.add(path)
        total += st.st_size
        inv.files.append(SourceFile(path, rel, language, st.st_size))
        if len(inv.files) > max_files or total > max_bytes:
            raise InputError(
                f"入力上限を超えた(上限: {max_files}ファイル、合計{max_bytes:,}バイト)。"
                f"--include <パターン> で対象を絞り込む"
            )

    if not real.is_dir():
        add(real, real.name)
        if not inv.files:
            raise InputError(f"スキャン対象にできるソースファイルではない: {target}")
        return inv

    links: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(real, followlinks=False, onerror=_raise):
        here = Path(dirpath)
        keep = []
        for name in sorted(dirnames):
            rel = (here / name).relative_to(real).as_posix()
            if name in excluded:
                inv.excluded_dirs.append(rel)
            elif (here / name).is_symlink():
                # ルート内を指すリンクなら、実体の側で列挙される
                inv.skipped_links.append(rel)
            else:
                keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = here / name
            rel = path.relative_to(real).as_posix()
            if path.is_symlink():
                links.append((path, rel))
            else:
                add(path, rel)

    # 実体を数え終えてから、ルート内を指すリンクのうち未登録のものだけを足す
    for path, rel in links:
        try:
            dest = path.resolve(strict=True)
        except (OSError, RuntimeError):     # 切れたリンク、循環
            inv.skipped_links.append(rel)
            continue
        if (not dest.is_relative_to(real)
                or excluded.intersection(dest.relative_to(real).parts[:-1])):
            inv.skipped_links.append(rel)
        else:
            add(dest, rel)
    return inv
