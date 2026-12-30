"""起動規則、応答の検査、スキーマ検証のテスト。"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vulnverify import detect, llm, schema
from vulnverify.errors import ConfigError, LLMStop

from . import fake_cli
from .fake_cli import MODEL, candidate, detection, model_usage, refusal, stream

SCHEMA = schema.load(detect.SCHEMA_NAME)


class EnvTest(unittest.TestCase):
    def test_metered_credentials_are_refused_without_showing_values(self):
        for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
                     "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX",
                     "AWS_BEARER_TOKEN_BEDROCK"):
            with self.subTest(name), self.assertRaises(LLMStop) as cm:
                llm.child_env({"PATH": "/bin", name: "s3cret"}, extra_allow=["*"])
            self.assertIn(name, str(cm.exception))
            self.assertNotIn("s3cret", str(cm.exception))

    def test_allow_list(self):
        env = {"PATH": "p", "HOME": "h", "https_proxy": "x", "CLAUDE_CODE_OAUTH_TOKEN": "t",
               "CLAUDECODE": "1", "OTHER_SECRET": "s", "CORP_PROXY_SOCK": "c"}
        self.assertEqual(set(llm.child_env(env)),
                         {"PATH", "HOME", "https_proxy", "CLAUDE_CODE_OAUTH_TOKEN"})
        self.assertIn("CORP_PROXY_SOCK", llm.child_env(env, ["CORP_*_SOCK"]))


class LaunchTest(unittest.TestCase):
    def cli(self, *replies, **kw):
        self.fake = fake_cli.install(self, *replies, **kw)
        return llm.ClaudeCLI(effort="medium", system_prompt="SYS")

    def test_arguments(self):
        cli = self.cli(stream(detection()))
        cli.complete("PROMPT", model=MODEL, schema=schema.for_cli(SCHEMA))
        call = self.fake.calls[0]
        args = call["args"]
        for flag, value in (("--tools", ""), ("--setting-sources", ""), ("--model", MODEL),
                            ("--output-format", "stream-json"), ("--system-prompt", "SYS"),
                            ("--effort", "medium")):
            self.assertEqual(args[args.index(flag) + 1], value)
        for flag in ("--strict-mcp-config", "--no-session-persistence", "--verbose", "-p"):
            self.assertIn(flag, args)
        self.assertNotIn("--bare", args)
        sent = json.loads(args[args.index("--json-schema") + 1])
        self.assertNotIn("$schema", sent)
        self.assertNotIn("$id", sent)
        self.assertIn("$defs", sent)
        self.assertNotIn("PROMPT", args)
        self.assertEqual((call["prompt"], call["files"]), ("PROMPT", []))
        self.assertFalse(os.path.exists(call["cwd"]))

    def test_alias_is_rejected(self):
        for model in ("sonnet", "--bare", "claude-sonnet-5-6 --bare"):
            with self.subTest(model), self.assertRaises(ConfigError):
                self.cli().args(model, None)

    def test_old_version(self):
        with self.assertRaises(LLMStop):
            self.cli(version="2.1.331 (Claude Code)").version()
        self.assertEqual(self.cli(version="2.2.0 (Claude Code)").version(), "2.2.0")

    def test_find_cli(self):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {"PATH": "/nonexistent", "HOME": home}, clear=True):
            with self.assertRaises(LLMStop):
                llm.find_cli()
            path = Path(home, ".local/bin/claude")
            path.parent.mkdir(parents=True)
            path.write_text("#!/bin/sh\n")
            path.chmod(0o755)
            self.assertEqual(llm.find_cli(), str(path))


class InspectTest(unittest.TestCase):
    def inspect(self, events, code=0, err=""):
        return llm.inspect(code, events, err, MODEL)

    def assertStops(self, reason, events, **kw):
        with self.assertRaises(LLMStop) as cm:
            self.inspect(events, **kw)
        self.assertEqual(cm.exception.code, reason)
        return cm.exception

    def test_ok(self):
        r = self.inspect(stream(detection()))
        self.assertEqual((r.status, r.data["unit_id"]), ("ok", "app.py"))
        self.assertEqual((r.meta["tokens_in"], r.meta["tokens_out"]), (60, 100))
        self.assertEqual(r.meta["utilization"], {"five_hour": 0.12})

    def test_overage_must_be_known_to_be_off(self):
        for rate in (False, {"isUsingOverage": True}, {"isUsingOverage": None},
                     {"overageStatus": "allowed"}, {"overageStatus": None}):
            with self.subTest(rate):
                self.assertStops("E_OVERAGE", stream(detection(), rate=rate))

    def test_overage_wins_over_refusal(self):
        events = refusal(detection())
        events[1]["rate_limit_info"]["isUsingOverage"] = True
        self.assertStops("E_OVERAGE", events)

    def test_tools(self):
        tool = {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash"}]}}
        self.assertStops("E_LLM_UNSAFE", stream(detection(), extra=[tool]))
        self.assertStops("E_LLM_UNSAFE", stream(detection(), init={"tools": ["Bash"]}))
        self.assertStops("E_LLM_UNSAFE", stream(detection(), init={"mcp_servers": [{}]}))
        self.assertStops("E_LLM_UNSAFE", stream(detection(), result={"permission_denials": [1]}))
        self.assertStops("E_LLM_UNSAFE", stream(detection())[1:])

    def test_api_key_source(self):
        self.assertStops("E_API_CREDENTIALS",
                         stream(detection(), init={"apiKeySource": "ANTHROPIC_API_KEY"}))

    def test_refusal_by_each_signal(self):
        r = self.inspect(refusal(detection(candidate())))
        self.assertEqual((r.status, r.data, r.detail["category"]), ("refusal", None, "cyber"))
        self.assertEqual(r.detail["signals"],
                         ["safety_stops", "model_refusal_fallback", "model_usage"])
        r = self.inspect(stream(detection(), result={"safety_stops": 1}))
        self.assertEqual((r.status, r.detail["signals"]), ("refusal", ["safety_stops"]))
        r = self.inspect(stream(detection(), result={"modelUsage": {
            MODEL: model_usage(0), "other": model_usage(5, "other")}}))
        self.assertEqual((r.status, r.detail["fallback_model"]), ("refusal", "other"))

    def test_other_models(self):
        r = self.inspect(stream(detection(), model="claude-opus-4-8"))
        self.assertEqual((r.status, r.detail), ("mismatch", {"observed_model": "claude-opus-4-8"}))
        both = {MODEL: model_usage(100), "other": model_usage(20, "other")}
        self.assertStops("E_LLM_UNSAFE", stream(detection(), result={"modelUsage": both}))
        both["other"]["outputTokens"] = 5
        self.assertEqual(self.inspect(stream(detection(), result={"modelUsage": both})).status,
                         "ok")

    def test_turns(self):
        for turns in (2, 3, 4):     # 構造化出力の出し直しで増えることがある
            self.assertEqual(
                self.inspect(stream(detection(), result={"num_turns": turns})).status, "ok")
        for turns in (llm.MAX_TURNS + 1, None, "2", True):
            self.assertStops("E_LLM_UNSAFE", stream(detection(), result={"num_turns": turns}))

    def test_extra_turns_do_not_relax_the_tool_and_model_checks(self):
        turns = {"num_turns": 4}
        self.assertStops("E_LLM_UNSAFE", stream(detection(), init={"tools": ["Bash"]},
                                                result=turns))
        self.assertStops("E_LLM_UNSAFE", stream(
            detection(), result={**turns, "permission_denials": [{"tool_name": "Bash"}]}))
        r = self.inspect(stream(detection(), model="claude-opus-4-8", result=turns))
        self.assertEqual(r.status, "mismatch")

    def test_missing_structured_output(self):
        self.assertStops("E_LLM_UNSAFE", stream(detection(), result={"structured_output": None}))

    def test_failures(self):
        self.assertTrue(self.assertStops("E_LLM_UNAVAILABLE", [], code=1).resumable)
        self.assertFalse(self.assertStops("E_NETWORK", [], code=1, err="write EPROTO").resumable)
        self.assertStops("E_NOT_LOGGED_IN", [
            {"type": "result", "is_error": True, "result": "Please run /login"}], code=1)
        self.assertTrue(self.assertStops(
            "E_LLM_UNAVAILABLE", stream(detection(), rate={"status": "rejected"},
                                        result={"is_error": True}), code=1).resumable)
        self.assertTrue(self.assertStops("E_LLM_UNAVAILABLE", stream(
            detection(), result={"is_error": True, "subtype": "error"}), code=1).resumable)


class SchemaTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(schema.errors(detection(candidate()), SCHEMA), [])

    def test_violations(self):
        cases = [
            [], {}, {**detection(), "extra": 1}, {**detection(), "unit_id": 1},
            detection(*[candidate()] * 11), detection(candidate(vuln_class="nope")),
            detection(candidate(cwe="78")), detection(candidate(title="x" * 121)),
            detection(candidate(sink=fake_cli.location(line=0))),
            detection(candidate(sink=fake_cli.location(line=True))),
            detection(candidate(sink=fake_cli.location(excerpt=""))),
        ]
        for data in cases:
            with self.subTest(str(data)[:60]):
                self.assertTrue(schema.errors(data, SCHEMA))

    def test_unknown_keyword_is_not_ignored(self):
        with self.assertRaises(ValueError):
            schema.errors(1, {"maximum": 0})


if __name__ == "__main__":
    unittest.main()
