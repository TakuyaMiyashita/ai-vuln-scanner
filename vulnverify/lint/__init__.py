"""PoC の静的チェック。実行する前に、契約に反する PoC を落とす。

方針: PoC は対象モジュールを読み込んで呼ぶ。eval / os.system / subprocess などの
シンクを PoC 本文から直接呼ぶことは、対象がそのシンクを使う場合でも例外にしない。
対象のハンドラを PoC の中に書き写してシンクを自分で呼ぶと、対象コードを一度も
実行せずにオラクルが発火し、対象の脆弱性を何も証明しないため。対象コードを
読み込んで呼んだ先でシンクに到達するのは当然の動作で、このチェックには掛からない。

これは早く落とすための検査で、安全性の境界ではない。静的チェックは回避できる
前提に立ち、隔離実行とシンク無害化の実行(シンクなしでも発火したら無効)を併用する。
"""
from __future__ import annotations

from collections.abc import Iterable

from ._common import E_POC_LINT, E_POC_SYNTAX, LintResult, PocSyntaxError, Violation
from ._javascript import check_javascript
from ._python import check_python

__all__ = ["E_POC_LINT", "E_POC_SYNTAX", "LintResult", "Violation", "lint_poc"]

_CHECKERS = {"python": check_python, "javascript": check_javascript}


def lint_poc(source: str, language: str, *, target_modules: Iterable[str] = (),
             nonces: Iterable[str] = ()) -> LintResult:
    """PoC を検査する。

    target_modules: 対象モジュール(Python は "pkg.mod"、JavaScript は "src/webhook"
        やパッケージ名)。省略すると、標準モジュールでもハーネスでもないものの
        読み込みを対象の読み込みとみなす。
    nonces: 連結済みのノンスや秘密値。ソースのどこかに現れたら違反にする。
    """
    try:
        check = _CHECKERS[language]
    except KeyError:
        raise ValueError(f"PoC Lint が対応していない言語: {language}") from None
    if isinstance(target_modules, str) or isinstance(nonces, str):
        raise TypeError("target_modules と nonces は文字列の列で渡す")
    try:
        violations = check(source, tuple(target_modules), tuple(n for n in nonces if n))
    except PocSyntaxError as e:
        return LintResult(E_POC_SYNTAX, (Violation("syntax", e.line, str(e)),))
    unique = tuple(sorted(set(violations), key=lambda v: (v.line, v.rule, v.message)))
    return LintResult(E_POC_LINT if unique else None, unique)
