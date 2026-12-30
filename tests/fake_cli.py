"""claude の代わり。stream-json の応答を組み立てて返す。"""
import copy
import json
import os
import re
from unittest import mock

from vulnverify import llm

MODEL = llm.DETECT_MODEL
POC_MODEL = llm.POC_MODEL
USAGE_TEXT = ("You are currently using your subscription to power your Claude Code usage\n\n"
              "Current session: 12% used · resets 4pm\nCurrent week (all models): 3% used\n")


def location(line=2, excerpt='os.system("x " + a)', file="app.py", symbol="f", end=None):
    return {"file": file, "start_line": line, "end_line": end or line, "symbol": symbol,
            "code_excerpt": excerpt}


def candidate(**over):
    base = {
        "vuln_class": "command_injection", "cwe": "CWE-78", "title": "t", "sink": location(),
        "source": {"kind": "function_arg", "location": location(1, "def f(a):"),
                   "parameter": "a"},
        "dataflow": [location()], "rationale": "r", "missing_or_bypassed_defense": "d",
        "confidence": "high", "preconditions": [],
        "repro_hint": {"entry_kind": "function_call", "entry_symbol": "f", "argument_shape": "a"},
    }
    return {**copy.deepcopy(base), **over}


def detection(*candidates, unit="app.py"):
    return {"unit_id": unit, "candidates": list(candidates),
            "no_finding_reason": None if candidates else "確認した"}


def poc(source, *, candidate_id="VV-0001", entry_kind="function_call", model=POC_MODEL, **over):
    """PoC生成段の応答。PoC生成は検出段と別のモデルで呼ぶので、既定を合わせる。"""
    return stream({"candidate_id": candidate_id, "entry_kind": entry_kind,
                   "poc_source": source, "setup_notes": "",
                   "expected_sink_args_contain_payload": True, **over}, model=model)


def model_usage(out=100, canonical=MODEL):
    return {"inputTokens": 10, "outputTokens": out, "cacheReadInputTokens": 20,
            "cacheCreationInputTokens": 30, "costUSD": 0.01, "canonicalModel": canonical}


def stream(data, *, model=MODEL, init=None, rate=None, result=None, extra=()):
    """正常な応答。init / rate / result は一部の項目の上書き(rate=False でその行を出さない)。"""
    events = [{"type": "system", "subtype": "init", "tools": ["StructuredOutput"],
               "mcp_servers": [], "apiKeySource": "none", "claude_code_version": "2.1.358",
               "cwd": "/tmp/secret-cwd", **(init or {})}]
    if rate is not False:
        events.append({"type": "rate_limit_event", "rate_limit_info": {
            "status": "allowed", "overageStatus": "rejected", "isUsingOverage": False,
            "unifiedWindows": {"five_hour": {"utilization": 0.12}}, **(rate or {})}})
    events += extra
    events.append({"type": "assistant", "message": {"model": model, "content": [
        {"type": "tool_use", "name": "StructuredOutput", "input": data}]}})
    events.append({
        "type": "result", "subtype": "success", "is_error": False, "num_turns": 2,
        "permission_denials": [], "safety_stops": 0, "total_cost_usd": 0.01, "duration_ms": 1500,
        "session_id": "secret-session", "modelUsage": {model: model_usage(canonical=model)},
        "structured_output": data, "result": json.dumps(data), **(result or {})})
    return events


def refusal(data):
    return stream(data, model="claude-sonnet-5", extra=[{
        "type": "system", "subtype": "model_refusal_fallback", "original_model": MODEL,
        "fallback_model": "claude-sonnet-5", "api_refusal_category": "cyber"}],
        result={"safety_stops": 2, "num_turns": 3, "modelUsage": {
            MODEL: model_usage(0), "claude-sonnet-5": model_usage(50, "claude-sonnet-5")}})


def lines(events, code=0, err=""):
    return code, "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), err


class FakeCLI:
    """replies を順に返す。関数なら、呼ばれたときの引数を渡して応答を作らせる。"""

    def __init__(self, *replies, version="2.1.358 (Claude Code)\n", usage=USAGE_TEXT):
        self.replies, self.version, self.usage = list(replies), version, usage
        self.calls = []

    def __call__(self, args, prompt, *, cwd, env, timeout):
        if args[1:] == ["--version"]:
            return 0, self.version, ""
        call = {"args": args, "prompt": prompt, "cwd": cwd, "env": env,
                "files": sorted(os.listdir(cwd))}
        if prompt == "/usage":
            return lines([{"type": "result", "result": self.usage}])
        self.calls.append(call)
        reply = self.replies.pop(0)
        if callable(reply):
            reply = reply(call)
        return reply if isinstance(reply, tuple) else lines(reply)


def install(test, *replies, environ=None, **kw):
    """本物の環境変数と claude に触れないようにして、FakeCLI を差し込む。"""
    fake = FakeCLI(*replies, **kw)
    env = {"PATH": "/usr/bin:/bin", "HOME": "/home/someone", **(environ or {})}
    for patch in (mock.patch.object(llm, "run_process", fake),
                  mock.patch.object(llm, "find_cli", return_value="/opt/claude"),
                  mock.patch.dict(os.environ, env, clear=True)):
        patch.start()
        test.addCleanup(patch.stop)
    return fake


def unit_of(call):
    return json.loads(re.search(r'unit_id は (".*?") を', call["prompt"])[1])
