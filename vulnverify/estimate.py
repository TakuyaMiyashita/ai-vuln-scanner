"""--dry-run の見積もり。LLM は呼ばない。

ここの係数はどれも校正していない仮の値で、桁の目安にしか使えない。
出力にも calibrated: false を必ず付ける。
"""
from __future__ import annotations

from .errors import InputError
from .ingest import Inventory

# USD / 100万トークン(入力, 出力)。単価を持っているモデルだけ換算する
PRICES = {"claude-sonnet-5-6": (2.0, 10.0)}
POC_PRICE = (2.0, 10.0)             # PoC生成段のモデルの単価。公式価格での確認前の仮の値

CHARS_PER_TOKEN_ASCII = 4.0
CHARS_PER_TOKEN_OTHER = 1.0
CLI_OVERHEAD_TOKENS = 2_379         # 1呼び出しごとの固定の上乗せ
DETECT_OUT_TOKENS = 1_000
POC_IN_TOKENS, POC_OUT_TOKENS = 12_000, 2_500
MAX_CANDIDATES_PER_UNIT = 10
MAX_POC_ATTEMPTS = 3


def _usd(tokens_in: float, tokens_out: float, price: tuple[float, float]) -> float:
    return (tokens_in * price[0] + tokens_out * price[1]) / 1_000_000


def estimate(inv: Inventory, settings: dict) -> dict:
    """low は候補0件、high は候補が上限まで出て全件を最大回数試した場合。"""
    units = len(inv.files)          # 解析単位は当面 1ファイル=1単位
    ascii_chars = other_chars = 0
    for f in inv.files:
        try:
            text = f.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            raise InputError(f"ファイルを読めない: {f.rel}: {e.strerror}") from e
        n = sum(c.isascii() for c in text)
        ascii_chars += n
        other_chars += len(text) - n

    poc_calls = 0
    if not settings["no_verify"]:
        candidates = min(units * MAX_CANDIDATES_PER_UNIT, settings["max_candidates"])
        poc_calls = candidates * MAX_POC_ATTEMPTS

    notes = [
        "係数は未校正の仮の値で、桁の目安にとどまる",
        "上限(max_llm_calls / budget_usd)を適用する前の値",
    ]
    calls = {"low": units, "high": units + poc_calls}
    price = PRICES.get(settings["model"])
    if units == 0:
        cost = {"low": 0.0, "high": 0.0}
    elif price is None:
        cost = None
        notes.append(f"{settings['model']} の単価を持っていないため換算額は出さない")
    else:
        source = ascii_chars / CHARS_PER_TOKEN_ASCII + other_chars / CHARS_PER_TOKEN_OTHER
        out = units * DETECT_OUT_TOKENS
        low = _usd(source, out, price)
        high = _usd(source + units * CLI_OVERHEAD_TOKENS, out, price) + poc_calls * _usd(
            POC_IN_TOKENS + CLI_OVERHEAD_TOKENS, POC_OUT_TOKENS, POC_PRICE)
        cost = {"low": round(low, 4), "high": round(high, 4)}

    return {
        "units": units,
        "bytes": inv.total_bytes,
        "chars": ascii_chars + other_chars,
        "llm_calls": calls,
        "cost_equiv_usd": cost,
        "calibrated": False,
        "may_exceed": {
            "max_llm_calls": calls["high"] > settings["max_llm_calls"],
            "budget_usd": None if cost is None else cost["high"] > settings["budget_usd"],
        },
        "notes": notes,
    }
