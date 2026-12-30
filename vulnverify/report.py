"""出力 JSON の器と終了コード。"""
from __future__ import annotations

from enum import IntEnum

from . import __version__
from .detect import SEVERITY, TEMPLATE_SHA256, Detection
from .errors import LLMStop
from .gateway import Gateway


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


def detection_report(settings: dict, result: Detection, gateway: Gateway, *, units: int,
                     started_at: str, duration_s: float) -> dict:
    """検出段だけを終えたレポート。候補はすべて未検証として出す。"""
    report = empty_report(settings, started_at=started_at, duration_s=duration_s)
    no_verify = settings["no_verify"]
    findings = []
    for n, item in enumerate(result.findings, 1):
        # 検証段に送る件数の上限。検証しないと指定されたときは関係がない
        skipped = not no_verify and n > settings["max_candidates"]
        findings.append({
            "id": f"VV-{n:04}",
            "status": "SKIPPED" if skipped else "UNVERIFIED",
            "reason_code": ("E_BUDGET" if skipped else
                            "E_VERIFY_DISABLED" if no_verify else "E_VERIFY_NOT_IMPLEMENTED"),
            "evidence_level": None,
            "reachability": "unknown",
            "candidate": item["candidate"],
            "severity_weight": SEVERITY[item["candidate"]["vuln_class"]],
            "context_truncated": item["context_truncated"],
            "location_check": item["location_check"],
            "merged_from": item["merged_from"],
            "attempts": [],
            "disclaimer": "LLM が挙げた候補で、実行による検証をしていない。脆弱性とは限らない",
        })

    cost = round(gateway.cost_usd, 6)
    called = gateway.calls > 0
    report["run"].update({
        "backend_version": ", ".join(sorted(gateway.versions)) or None,
        "models_observed": sorted(gateway.models),
        "llm_calls": gateway.calls,
        "usage_source": None if not called else
        "estimated" if gateway.cost_estimated else "reported",
        "tokens": {"in": gateway.tokens_in, "out": gateway.tokens_out},
        "proxies": {"in_chars": gateway.in_chars, "out_chars": gateway.out_chars,
                    "llm_duration_s": round(gateway.duration_ms / 1000, 3)},
        "cost_equiv_usd": {"low": cost, "high": cost, "pricing_ref": None},
        "prompt_templates": {"detect": TEMPLATE_SHA256, "poc": None},
    })
    if result.stopped and result.stopped.code in ("E_OVERAGE", "E_API_CREDENTIALS"):
        report["run"]["actual_spend"] = "不明(従量課金でないことを確認できず、途中で止めた)"
    elif called:
        report["run"]["actual_spend"] = "サブスクリプションの枠内(超過利用が無効なことを応答ごとに確認)"
    skipped = sum(f["status"] == "SKIPPED" for f in findings)
    report["summary"].update({
        "units": units,
        "candidates_raw": result.raw,
        "location_hallucinated": len(result.hallucinated),
        "after_dedup": len(findings),
        "unverified": len(findings) - skipped,
        "skipped_by_budget": skipped,
    })
    report["findings"] = findings
    report["diagnostics"] = {
        "verification": "disabled" if no_verify else "not_implemented",
        "unanalyzed": result.unanalyzed,
        "stopped": None if result.stopped is None else
        {"reason_code": result.stopped.code, "message": str(result.stopped)},
        "location_hallucinated": result.hallucinated,
        "out_of_scope": result.out_of_scope,
        "cache_hits": gateway.cache_hits,
        "effort": settings["effort"],
        "rate_limit_utilization": gateway.utilization,
    }
    return report


def detection_exit_code(report: dict, stopped: LLMStop | None) -> ExitCode:
    """読めていないコードや検証していない候補があるのに、0 で終わらないようにする。"""
    if stopped is not None and stopped.resumable:
        return ExitCode.INCOMPLETE
    diagnostics = report["diagnostics"]
    if stopped is not None or diagnostics["unanalyzed"]:
        return ExitCode.TOOL_ERROR
    if report["findings"] and diagnostics["verification"] == "not_implemented":
        return ExitCode.TOOL_ERROR
    return ExitCode.OK


def exit_code(report: dict, *, stopped_early: bool = False) -> ExitCode:
    """途中終了は REPRODUCED の有無より優先する(結果が揃っていないことを隠さない)。"""
    if stopped_early:
        return ExitCode.INCOMPLETE
    if any(f["status"] == "REPRODUCED" for f in report["findings"]):
        return ExitCode.REPRODUCED
    return ExitCode.OK
