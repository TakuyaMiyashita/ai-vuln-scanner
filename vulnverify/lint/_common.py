"""言語によらない定義。"""
from __future__ import annotations

from dataclasses import dataclass

E_POC_LINT = "E_POC_LINT"
E_POC_SYNTAX = "E_POC_SYNTAX"

HARNESS_MODULES = frozenset({"harness", "vulnverify_harness"})
HARNESS_API = frozenset({"target", "payload", "benign", "invoke", "fixture"})

# オラクルの観測先を指す固定の名前。値(ノンス)は実行ごとに変わるので引数で受け取る
CANARY_MARKERS = ("CANARY_DIR", "vv-canary", "__vv_secret", "vv-secret", "vv-outside", "<vv-x")


@dataclass(frozen=True)
class Violation:
    rule: str       # forbidden-api / harness / missing-payload / missing-target / canary / ...
    line: int       # 1始まり。ファイル全体に対するものは 0
    message: str


@dataclass(frozen=True)
class LintResult:
    reason_code: str | None
    violations: tuple[Violation, ...]

    @property
    def ok(self) -> bool:
        return self.reason_code is None


class PocSyntaxError(Exception):
    def __init__(self, message: str, line: int = 0):
        super().__init__(message)
        self.line = line


def missing_payload() -> Violation:
    return Violation("missing-payload", 0,
                     "harness.payload() を呼んでいない。攻撃入力はハーネスから受け取る")


def missing_target() -> Violation:
    return Violation("missing-target", 0,
                     "対象モジュールを読み込んで使っていない。処理を書き写さず、対象を呼ぶ")


def nonce_in_source(source: str, nonces: tuple[str, ...]) -> list[Violation]:
    """コメントも含めて探す。ノンスはランダム値なので、偶然の一致は考えなくてよい。"""
    return [
        Violation("canary", source.count("\n", 0, source.index(n)) + 1,
                  "ノンスまたは秘密値が PoC に直接書かれている")
        for n in nonces if n in source
    ]


def canary_in_text(text: str, line: int, nonces: tuple[str, ...]) -> list[Violation]:
    """文字列リテラル(連結を畳み込んだもの)1つを検査する。"""
    found = []
    if any(n in text for n in nonces):
        found.append(Violation("canary", line, "ノンスまたは秘密値が PoC に直接書かれている"))
    found += [
        Violation("canary", line, f"オラクルの観測先 {m} を PoC が直接参照している")
        for m in CANARY_MARKERS if m in text
    ]
    return found
