"""検出段。ソースを LLM に読ませて候補を集め、位置が実在するものだけを残す。

ここで得られるのは候補で、脆弱性の証明ではない。
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .errors import LLMStop
from .units import Unit

_PROMPTS = Path(__file__).parent / "prompts"
SYSTEM_PROMPT = (_PROMPTS / "system.md").read_text(encoding="utf-8").strip()
TEMPLATE = (_PROMPTS / "detect.md").read_text(encoding="utf-8")
TEMPLATE_SHA256 = hashlib.sha256(TEMPLATE.encode()).hexdigest()
SCHEMA_NAME = "detection.schema.json"

# --classes の名前 → (vuln_class, 説明)
CLASSES = {
    "cmdi": ("command_injection", "シェルやプロセス起動に渡るコマンドの注入(CWE-78 など)"),
    "sqli": ("sql_injection", "SQL 文の組み立てへの注入(CWE-89)"),
    "path": ("path_traversal", "想定したディレクトリの外のファイルに届くパスの操作(CWE-22 など)"),
    "codeinj": ("code_injection", "eval / exec / Function などでのコードとしての評価(CWE-94、CWE-95)"),
    "ssrf": ("ssrf", "サーバーから任意の宛先へのリクエスト(CWE-918)"),
    "deser": ("insecure_deserialization", "信頼できないデータの安全でない復元(CWE-502)"),
}
SEVERITY = {
    "command_injection": 10, "code_injection": 10, "insecure_deserialization": 9,
    "sql_injection": 9, "path_traversal": 7, "ssrf": 7,
}
_CONFIDENCE = {"high": 1.0, "medium": 0.6, "low": 0.3}
_VERIFIABLE_LANGUAGES = ("python", "javascript", "typescript")

EXCERPT_MARGIN = 3      # 行番号のずれを許す行数
_MIN_EXCERPT = 4        # 空白を除いてこれより短い抜粋は、どこにでも一致するので照合に使わない


@dataclass
class Detection:
    findings: list[dict] = field(default_factory=list)      # {"candidate", "unit", ...}
    raw: int = 0
    hallucinated: list[dict] = field(default_factory=list)
    out_of_scope: list[dict] = field(default_factory=list)
    unanalyzed: list[dict] = field(default_factory=list)
    stopped: LLMStop | None = None


def render(unit: Unit, classes: list[str]) -> str:
    values = {
        "classes": "\n".join(f"- {name}: {text}" for name, text in (CLASSES[c] for c in classes)),
        "unit_id": json.dumps(unit.id, ensure_ascii=False),
        "file": json.dumps(unit.file, ensure_ascii=False),
        "language": unit.language,
        "source": unit.numbered(),
    }
    # 1回の走査で置き換える。ソースの中に {{file}} などがあっても展開しない
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], TEMPLATE)


def _squash(text: str) -> str:
    return "".join(text.split())


def location_exists(loc: dict, unit: Unit) -> bool:
    """行番号の前後に抜粋の原文があるか。空白の違いと、写し込まれた行番号は無視する。"""
    start, end = loc["start_line"], loc["end_line"]
    if loc["file"].removeprefix("./") != unit.file or not start <= end <= len(unit.lines):
        return False
    window = _squash("".join(unit.lines[max(0, start - 1 - EXCERPT_MARGIN):end + EXCERPT_MARGIN]))
    excerpt = loc["code_excerpt"]
    return any(len(s) >= _MIN_EXCERPT and s in window for s in (
        _squash(excerpt), _squash(re.sub(r"(?m)^\s*\d+: ?", "", excerpt))))


def _rank(c: dict) -> tuple:
    return (_CONFIDENCE[c["confidence"]], len(c["dataflow"]))


def _same(a: dict, b: dict) -> bool:
    if ((a["vuln_class"], a["sink"]["file"], a["sink"]["symbol"])
            != (b["vuln_class"], b["sink"]["file"], b["sink"]["symbol"])):
        return False
    return (a["source"]["parameter"] == b["source"]["parameter"]
            or (a["sink"]["start_line"] <= b["sink"]["end_line"]
                and b["sink"]["start_line"] <= a["sink"]["end_line"]))


def dedup(items: list[dict]) -> list[dict]:
    """同じ問題を指す候補をまとめる。LLM には判定させない(分母が実行ごとに変わるため)。"""
    kept: list[dict] = []
    for item in sorted(items, key=lambda i: _rank(i["candidate"]), reverse=True):
        for other in kept:
            if _same(item["candidate"], other["candidate"]):
                other["merged_from"].append(item["candidate"])
                break
        else:
            kept.append({**item, "merged_from": []})
    return kept


def priority(item: dict) -> float:
    c = item["candidate"]
    bonus = 1.2 if item["language"] in _VERIFIABLE_LANGUAGES else 1.0
    return SEVERITY.get(c["vuln_class"], 1) * _CONFIDENCE[c["confidence"]] * bonus


def run(units: list[Unit], classes: list[str], gateway, progress=lambda message: None) -> Detection:
    result = Detection()
    wanted = {CLASSES[c][0] for c in classes}
    items = []

    def skip(unit: Unit, code: str, detail: dict):
        result.unanalyzed.append({"unit": unit.id, "reason_code": code, "detail": detail})

    for i, unit in enumerate(units):
        if unit.too_large:
            skip(unit, "E_INPUT_TOO_LARGE", {})
            continue
        progress(f"[{i + 1}/{len(units)}] {json.dumps(unit.id, ensure_ascii=False)}")

        def check(data: dict) -> list[str]:
            return [] if data["unit_id"] == unit.id else ["$.unit_id: 指定した値と違う"]

        try:
            r = gateway.complete(render(unit, classes), check)
        except LLMStop as e:
            # 読めた分の候補を捨てずに出し、残りは未解析として数える
            result.stopped = e
            for rest in units[i:]:
                skip(rest, e.code, {})
            break
        if r.status != "ok":
            skip(unit, {"refusal": "E_LLM_REFUSAL", "mismatch": "E_LLM_MODEL_MISMATCH",
                        "schema": "E_LLM_SCHEMA"}[r.status], r.detail)
            continue

        for c in r.data["candidates"]:
            result.raw += 1
            where = {"unit": unit.id, "vuln_class": c["vuln_class"], "file": c["sink"]["file"],
                     "start_line": c["sink"]["start_line"]}
            if not location_exists(c["sink"], unit):
                result.hallucinated.append({**where, "reason_code": "E_LOCATION_HALLUCINATED"})
            elif c["vuln_class"] not in wanted:
                result.out_of_scope.append(where)
            else:
                items.append({
                    "candidate": c, "unit": unit.id, "language": unit.language,
                    "context_truncated": unit.partial,
                    "location_check": {
                        "sink": True,
                        "source": location_exists(c["source"]["location"], unit),
                        "dataflow": all(location_exists(s, unit) for s in c["dataflow"])
                        if c["dataflow"] else None,
                    },
                })

    result.findings = sorted(dedup(items), key=lambda i: (
        -priority(i), i["candidate"]["sink"]["file"], i["candidate"]["sink"]["start_line"]))
    return result
