"""ソースファイルを、1回の LLM 呼び出しで読む単位に分ける。"""
from __future__ import annotations

from dataclasses import dataclass

from .errors import InputError
from .ingest import Inventory, SourceFile

CHARS_PER_TOKEN_ASCII = 4.0
CHARS_PER_TOKEN_OTHER = 1.0
MAX_UNIT_TOKENS = 24_000


def tokens(text: str) -> float:
    """文字数からのトークン数の概算。係数は未校正。"""
    n = sum(c.isascii() for c in text)
    return n / CHARS_PER_TOKEN_ASCII + (len(text) - n) / CHARS_PER_TOKEN_OTHER


@dataclass(frozen=True)
class Unit:
    id: str
    file: str                   # 表示とプロンプトに使うパス
    language: str
    lines: tuple[str, ...]      # ファイル全体の行(位置の照合に使う)
    start: int                  # この単位が受け持つ行の範囲(1始まり、両端を含む)
    end: int

    @property
    def partial(self) -> bool:
        return (self.start, self.end) != (1, len(self.lines))

    @property
    def too_large(self) -> bool:
        return tokens(self.numbered()) > MAX_UNIT_TOKENS * 1.5

    def numbered(self) -> str:
        return "\n".join(f"{n}: {self.lines[n - 1]}" for n in range(self.start, self.end + 1))


def read_text(f: SourceFile) -> str:
    try:
        return f.path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise InputError(f"ファイルを読めない: {f.rel}: {e.strerror}") from e


def split(f: SourceFile, text: str) -> list[Unit]:
    """空白だけのファイルは0単位。大きいファイルは行の境界で分ける。

    分割点は、できるだけ字下げのない行(関数やクラスの先頭)に合わせる。
    """
    if not text.strip():
        return []
    # UTF-8 にできないファイル名でも、プロンプトと JSON に書けるようにする
    name = f.rel.encode("utf-8", "backslashreplace").decode("utf-8")
    # splitlines() は改ページなどでも分割し、エディタの行番号とずれる
    lines = tuple(text.removesuffix("\n").split("\n"))

    ranges = []
    start, size, boundary = 1, 0.0, None
    costs = [tokens(line) + 2 for line in lines]
    n = 1
    while n <= len(lines):
        if n > start and lines[n - 1][:1].strip() not in ("", "}", ")", "]", "#", "/"):
            boundary = n
        if n > start and size + costs[n - 1] > MAX_UNIT_TOKENS:
            # 前半で切ると細切れになるので、境界が後半にあるときだけ使う
            cut = boundary if boundary and boundary - start > (n - start) // 2 else n
            ranges.append((start, cut - 1))
            start, size, boundary = cut, sum(costs[cut - 1:n - 1]), None
            continue
        size += costs[n - 1]
        n += 1
    ranges.append((start, len(lines)))

    if len(ranges) == 1:
        return [Unit(name, name, f.language, lines, 1, len(lines))]
    return [Unit(f"{name}#L{a}-L{b}", name, f.language, lines, a, b) for a, b in ranges]


def build(inv: Inventory) -> list[Unit]:
    return [u for f in inv.files for u in split(f, read_text(f))]
