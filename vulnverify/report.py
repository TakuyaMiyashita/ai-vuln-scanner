"""出力 JSON の器と終了コード。"""
from __future__ import annotations

from enum import IntEnum

from . import __version__


class ExitCode(IntEnum):
    OK = 0              # 完走し、REPRODUCED なし
    REPRODUCED = 1      # 完走し、REPRODUCED あり
    TOOL_ERROR = 2      # ツールエラー、未実装
    INCOMPLETE = 3      # 予算超過または利用上限で途中終了


def tool_info() -> dict:
    # commit は、配布物に版を埋め込む仕組みができるまで不明として null にする
    return {"name": "vulnverify", "version": __version__, "commit": None}


def empty_report(settings: dict, *, started_at: str, duration_s: float) -> dict:
    """候補0件・LLM呼び出し0回のレポート。測っていない項目は null にする。"""
    return {
        "tool": tool_info(),
        "run": {
            "backend": settings["llm"],
            "backend_version": None,
            "model_requested": settings["model"],
            "models_observed": [],
            "isolation_level": None,
            "llm_calls": 0,
            "max_llm_calls": settings["max_llm_calls"],
            "budget_usd_equiv": settings["budget_usd"],
            "usage_source": None,
            "tokens": {"in": 0, "out": 0},
            "proxies": {"in_chars": 0, "out_chars": 0, "llm_duration_s": 0},
            "cost_equiv_usd": {"low": 0.0, "high": 0.0, "pricing_ref": None},
            "actual_spend": "なし(LLM呼び出し0回)",
            "prompt_templates": {"detect": None, "poc": None},
            "started_at": started_at,
            "duration_s": round(duration_s, 3),
        },
        "summary": {
            "units": 0,
            "candidates_raw": 0,
            "location_hallucinated": 0,
            "after_dedup": 0,
            "verified": {"REPRODUCED": 0, "NOT_REPRODUCED": 0, "INCONCLUSIVE": 0},
            "unverified": 0,
            "skipped_by_budget": 0,
        },
        "findings": [],
    }


def exit_code(report: dict, *, stopped_early: bool = False) -> ExitCode:
    """途中終了は REPRODUCED の有無より優先する(結果が揃っていないことを隠さない)。"""
    if stopped_early:
        return ExitCode.INCOMPLETE
    if any(f["status"] == "REPRODUCED" for f in report["findings"]):
        return ExitCode.REPRODUCED
    return ExitCode.OK
