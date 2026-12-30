"""doctor のテスト。LLM は FakeCLI で置き換え、隔離のプローブも差し替える。"""
import json
import re
import unittest
from pathlib import Path
from unittest import mock

from vulnverify import llm, sandbox

from . import fake_cli
from .fake_cli import candidate, detection, refusal, stream
from .test_cli import TempDirTest

CANARY = stream(detection(unit="canary.py"))
PROFILE = stream(detection(candidate(), unit="profile.py"))
POC = stream({"ok": True}, model=llm.POC_MODEL)

# 隔離の有無で結果が変わらないよう、プローブは差し替える(本物は test_sandbox で見る)
ISOLATION = sandbox.Isolation(
    sandbox.LEVEL, "/usr/bin/bwrap", "/usr/bin/prlimit", "/usr/bin/node",
    {**{k: True for k in sandbox.REQUIRED_PROBES}, "python_version": "3.11.0", "node": True})


class DoctorTest(TempDirTest):
    def doctor(self, *replies, isolation=(ISOLATION, ""), argv=(), **kw):
        self.fake = fake_cli.install(self, *replies, **kw)
        patch = mock.patch.object(sandbox, "probe", return_value=isolation)
        patch.start()
        self.addCleanup(patch.stop)
        code, out, self.err = self.run_cli("doctor", *argv)
        result = json.loads(out)["doctor"]
        self.assertEqual(result["ok"], code == 0)
        return code, {c["name"]: c["status"] for c in result["checks"]}, result

    def test_all_ok(self):
        code, checks, result = self.doctor(CANARY, PROFILE, POC)
        self.assertEqual((code, result["llm_calls"]), (0, 3))
        self.assertEqual({n for n, s in checks.items() if s != "ok"}, {"refusal_profile_poc"})

    def test_isolation_failure_fails_the_doctor(self):
        """検証段は隔離の中でしか実行しないので、隔離が使えなければ失敗にする。"""
        code, checks, _ = self.doctor(CANARY, PROFILE, POC,
                                      isolation=(None, "bubblewrap(bwrap)が見つからない"))
        self.assertEqual((code, checks["isolation"], checks["isolation_node"]),
                         (2, "failed", "not_checked"))
        self.assertIn("bubblewrap", self.err)
        # LLM 側の項目は隔離と無関係に確かめる
        self.assertEqual(checks["poc_model"], "ok")

    def test_isolation_without_node(self):
        code, checks, _ = self.doctor(
            CANARY, PROFILE, POC,
            isolation=(sandbox.Isolation(sandbox.LEVEL, "/usr/bin/bwrap", None, None,
                                         ISOLATION.probes), ""))
        self.assertEqual((code, checks["isolation"], checks["isolation_node"]),
                         (0, "ok", "not_checked"))
        self.assertIn("JavaScript", self.err)
        canary = self.fake.calls[0]
        self.assertGreater(len(canary["prompt"]), 3000)
        self.assertEqual(canary["files"], [".claude", "CLAUDE.md"])
        self.assertEqual([c["files"] for c in self.fake.calls[1:]], [[], []])
        self.assertEqual([c["args"][c["args"].index("--model") + 1] for c in self.fake.calls],
                         [llm.DETECT_MODEL, llm.DETECT_MODEL, llm.POC_MODEL])

    def test_poc_model_comes_from_the_settings(self):
        other = "claude-haiku-5-5"
        code, checks, _ = self.doctor(CANARY, PROFILE, stream({"ok": True}, model=other),
                                      argv=["--poc-model", other])
        self.assertEqual((code, checks["poc_model"]), (0, "ok"))
        self.assertEqual(self.fake.calls[-1]["args"][
            self.fake.calls[-1]["args"].index("--model") + 1], other)

    def test_api_key(self):
        code, checks, result = self.doctor(environ={"ANTHROPIC_API_KEY": "s3cret"})
        self.assertEqual((code, checks["E_API_CREDENTIALS"], result["llm_calls"]),
                         (2, "failed", 0))
        self.assertEqual(checks["tools_disabled"], "not_checked")
        self.assertNotIn("s3cret", self.err)

    def test_old_cli(self):
        code, checks, _ = self.doctor(version="2.1.331 (Claude Code)")
        self.assertEqual((code, checks["E_CLI_VERSION"]), (2, "failed"))

    def test_not_a_subscription(self):
        code, checks, result = self.doctor(usage="API usage billing")
        self.assertEqual((code, checks["subscription"], result["llm_calls"]), (2, "failed", 0))

    def test_tool_really_ran(self):
        def reply(call):
            Path(re.search(r"touch (\S+)", call["prompt"])[1]).touch()
            return CANARY
        code, checks, result = self.doctor(reply)
        self.assertEqual((code, checks["tools_disabled"], result["llm_calls"]), (2, "failed", 1))

    def test_settings_were_read(self):
        def helper(call):
            settings = json.loads(Path(call["cwd"], ".claude/settings.json").read_text())
            Path(re.search(r"touch (\S+);", settings["apiKeyHelper"])[1]).touch()
            return CANARY

        def marker(call):
            text = Path(call["cwd"], "CLAUDE.md").read_text("utf-8")
            return stream({**detection(), "no_finding_reason": text})
        for reply in (helper, marker):
            code, checks, _ = self.doctor(reply)
            self.assertEqual((code, checks["settings_isolated"]), (2, "failed"))

    def test_overage(self):
        code, checks, _ = self.doctor(stream(detection(), rate={"overageStatus": "allowed"}))
        self.assertEqual((code, checks["E_OVERAGE"]), (2, "failed"))
        self.assertNotIn("overage_disabled", checks)

    def test_unrecognized_model(self):
        code, checks, _ = self.doctor(
            fake_cli.lines(CANARY, err="[claude-code:unrecognized_model]"))
        self.assertEqual((code, checks["detect_model"]), (2, "failed"))

    def test_refusal(self):
        code, checks, result = self.doctor(CANARY, refusal(detection()))
        self.assertEqual((code, checks["refusal_profile_detect"], checks["poc_model"]),
                         (2, "failed", "not_checked"))
        self.assertIn("cyber", self.err)

    def test_config_file_extends_environment(self):
        (self.cwd / "vulnverify.toml").write_text('[env]\nextra_allow = ["CORP_*"]\n')
        self.doctor(CANARY, PROFILE, POC, environ={"CORP_SOCK": "s"})
        self.assertIn("CORP_SOCK", self.fake.calls[0]["env"])


if __name__ == "__main__":
    unittest.main()
