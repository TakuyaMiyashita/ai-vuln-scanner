"""CLI 骨格のテスト。ネットワークと LLM は使わない。"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vulnverify import cli, config, ingest, llm
from vulnverify.errors import ConfigError, InputError, LLMStop
from vulnverify.report import ExitCode, empty_report, exit_code

REPO = Path(__file__).resolve().parent.parent


class TempDirTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.src = self.tmp / "src"
        self.src.mkdir()
        self.cwd = self.tmp / "cwd"
        self.cwd.mkdir()
        old = os.getcwd()
        os.chdir(self.cwd)
        self.addCleanup(os.chdir, old)

    def write(self, rel, text="x = 1\n"):
        path = self.src / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main([str(a) for a in argv])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()


class ScanTest(TempDirTest):
    def test_empty_directory(self):
        code, out, err = self.run_cli("scan", self.src)
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertEqual(list(report), ["tool", "run", "summary", "findings"])
        self.assertEqual(report["tool"]["name"], "vulnverify")
        self.assertEqual(report["run"]["llm_calls"], 0)
        self.assertEqual(report["run"]["max_llm_calls"], 80)
        self.assertEqual(report["summary"]["units"], 0)
        self.assertEqual(report["summary"]["candidates_raw"], 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(set(report["run"]), {
            "backend", "backend_version", "model_requested", "poc_model_requested",
            "models_observed",
            "isolation_level", "llm_calls", "max_llm_calls", "budget_usd_equiv", "usage_source",
            "tokens", "proxies", "cost_equiv_usd", "actual_spend", "prompt_templates",
            "started_at", "duration_s"})
        self.assertEqual(set(report["summary"]), {
            "units", "candidates_raw", "location_hallucinated", "after_dedup", "verified",
            "unverified", "skipped_by_budget"})

    def test_nonempty_directory_is_not_reported_as_clean(self):
        # LLM を呼べなかったら、レポートを出さずにツールエラーにする
        self.write("app.py")
        with mock.patch.object(llm, "find_cli", side_effect=LLMStop("E_CLI_NOT_FOUND", "ない")), \
                mock.patch.dict(os.environ, {"PATH": "/bin"}, clear=True):
            code, out, err = self.run_cli("scan", self.src)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("ない", err)

    def test_out_file(self):
        code, out, _ = self.run_cli("scan", self.src, "--out", "r.json")
        self.assertEqual((code, out), (0, ""))
        self.assertEqual(json.loads((self.cwd / "r.json").read_text("utf-8"))["findings"], [])

    def test_unwritable_out_is_tool_error(self):
        code, _, _ = self.run_cli("scan", self.src, "--out", "missing/r.json")
        self.assertEqual(code, 2)

    def test_unimplemented_formats(self):
        for fmt in ("sarif", "md"):
            code, out, err = self.run_cli("scan", self.src, "--format", fmt)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("未実装", err)

    def test_missing_path(self):
        self.assertEqual(self.run_cli("scan", self.tmp / "nope")[0], 2)

    def test_bad_arguments(self):
        for extra in (["--max-candidates", "-1"], ["--max-llm-calls", "x"],
                      ["--budget-usd", "nan"], ["--classes", "cmdi,nope"], ["--classes", ","],
                      ["--isolation", "none"], ["--lang", "cobol"], ["--max-cand", "3"]):
            with self.subTest(extra):
                code, out, _ = self.run_cli("scan", self.src, *extra)
                self.assertEqual((code, out), (2, ""))

    def test_all_documented_options_parse(self):
        code, out, _ = self.run_cli(
            "scan", self.src, "--lang", "python", "--classes", "cmdi,deser",
            "--max-candidates", 5, "--max-llm-calls", 9, "--budget-usd", 1.5,
            "--max-calls-per-window", 3, "--max-calls-per-week", 4, "--isolation", "bwrap",
            "--allow-weak-isolation", "--llm", "replay", "--model", "m", "--effort", "low",
            "--cache-dir", "c", "--cache-mode", "replay", "--resume", "--format", "json",
            "--no-verify")
        self.assertEqual(code, 0)
        run = json.loads(out)["run"]
        self.assertEqual((run["backend"], run["model_requested"], run["max_llm_calls"],
                          run["budget_usd_equiv"]), ("replay", "m", 9, 1.5))

    def test_unexpected_exception_is_not_exit_code_1(self):
        with mock.patch.object(ingest, "collect", side_effect=RuntimeError("boom")):
            code, out, err = self.run_cli("scan", self.src)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("boom", err)

    def test_module_entry_point(self):
        p = subprocess.run([sys.executable, "-B", "-m", "vulnverify", "scan", str(self.src)],
                           cwd=REPO, capture_output=True,
                           env={**os.environ, "PYTHONIOENCODING": "ascii"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["findings"], [])


class DryRunTest(TempDirTest):
    def estimate(self, *extra):
        code, out, _ = self.run_cli("scan", self.src, "--dry-run", *extra)
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["dry_run"])
        return data["estimate"]

    def test_empty(self):
        est = self.estimate()
        self.assertEqual(est["llm_calls"], {"low": 0, "high": 0})
        self.assertEqual(est["cost_equiv_usd"], {"low": 0.0, "high": 0.0})

    def test_counts(self):
        self.write("a.py", "あ" * 10 + "a" * 40)
        self.write("b.js")
        est = self.estimate()
        self.assertEqual(est["units"], 2)
        self.assertEqual(est["chars"], 50 + 6)
        self.assertEqual(est["llm_calls"], {"low": 2, "high": 2 + 20 * 3})
        self.assertFalse(est["calibrated"])
        self.assertLess(est["cost_equiv_usd"]["low"], est["cost_equiv_usd"]["high"])
        self.assertFalse(est["may_exceed"]["max_llm_calls"])
        self.assertTrue(est["may_exceed"]["budget_usd"])

    def test_no_verify(self):
        self.write("a.py")
        self.assertEqual(self.estimate("--no-verify")["llm_calls"], {"low": 1, "high": 1})

    def test_unknown_price(self):
        self.write("a.py")
        est = self.estimate("--model", "other")
        self.assertIsNone(est["cost_equiv_usd"])
        self.assertIsNone(est["may_exceed"]["budget_usd"])


class UnimplementedCommandTest(TempDirTest):
    def test_honest_failure(self):
        for argv in (["bench", "t1"], ["bench", "t2v", "--replay"],
                     ["bench", "t3", "--baselines", "semgrep", "--series", "v0,v1"]):
            with self.subTest(argv):
                code, out, err = self.run_cli(*argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("未実装", err)

    def test_unknown_suite(self):
        self.assertEqual(self.run_cli("bench", "t9")[0], 2)


class ConfigTest(TempDirTest):
    def conf(self, text):
        path = self.cwd / config.CONFIG_NAME
        path.write_text(text, encoding="utf-8")
        return path

    def test_file_then_cli_precedence(self):
        self.conf('[scan]\nmax_llm_calls = 7\nbudget_usd = 1\n[env]\nextra_allow = ["A_*"]\n')
        run = json.loads(self.run_cli("scan", self.src)[1])["run"]
        self.assertEqual((run["max_llm_calls"], run["budget_usd_equiv"]), (7, 1.0))
        run = json.loads(self.run_cli("scan", self.src, "--max-llm-calls", 0)[1])["run"]
        self.assertEqual(run["max_llm_calls"], 0)

    def test_env_allow_list(self):
        path = self.conf('[env]\nextra_allow = ["A_*"]\n')
        self.assertEqual(config.merge({}, config.load_file(path))["env_extra_allow"], ["A_*"])

    def test_rejects_mistakes(self):
        for text in ("[scan]\nmax_llm_cals = 1", "[scna]\n", "[scan]\nmax_llm_calls = true",
                     "[scan]\nmax_llm_calls = 1.5", '[scan]\nno_verify = "yes"',
                     '[scan]\nllm = "x"', "[scan]\nllm = []", '[scan]\nclasses = "cmdi"',
                     '[env]\nextra_allow = "A"', "[env]\nother = 1", "scan = 1", "[scan"):
            with self.subTest(text):
                path = self.conf(text)
                with self.assertRaises(ConfigError):
                    config.load_file(path)
                self.assertEqual(self.run_cli("scan", self.src)[0], 2)

    def test_config_inside_target_needs_explicit_flag(self):
        self.conf("[scan]\nmax_llm_calls = 7\n")
        code, out, err = self.run_cli("scan", ".")
        self.assertEqual(json.loads(out)["run"]["max_llm_calls"], 80)
        self.assertIn("--config", err)
        out = self.run_cli("scan", ".", "--config", config.CONFIG_NAME)[1]
        self.assertEqual(json.loads(out)["run"]["max_llm_calls"], 7)

    def test_missing_explicit_config(self):
        self.assertEqual(self.run_cli("scan", self.src, "--config", "nope.toml")[0], 2)


class IngestTest(TempDirTest):
    def rels(self, **kw):
        return [f.rel for f in ingest.collect(self.src, **kw).files]

    def test_filters(self):
        for rel in ("a.py", "pkg/b.ts", "README.md", "x.min.js", "node_modules/m/i.js",
                    "vendor/v.go", "tests/test_a.py"):
            self.write(rel)
        self.assertEqual(self.rels(), ["a.py", "pkg/b.ts"])
        self.assertEqual(self.rels(lang="typescript"), ["pkg/b.ts"])
        self.assertEqual(self.rels(include=["pkg/*"]), ["pkg/b.ts"])
        self.assertIn("tests/test_a.py", self.rels(include_tests=True))

    def test_single_file(self):
        path = self.write("a.py")
        self.assertEqual([f.rel for f in ingest.collect(path).files], ["a.py"])
        with self.assertRaises(InputError):
            ingest.collect(self.write("notes.txt"))

    def test_file_count_boundary(self):
        for i in range(ingest.MAX_FILES):
            self.write(f"f{i:03}.py")
        self.assertEqual(len(self.rels()), ingest.MAX_FILES)
        self.write("one_more.py")
        code, _, err = self.run_cli("scan", self.src, "--dry-run")
        self.assertEqual(code, 2)
        self.assertIn("--include", err)
        self.assertEqual(self.rels(include=["one*"]), ["one_more.py"])

    def test_total_size_boundary(self):
        self.write("a.py", "a" * (ingest.MAX_BYTES - 1))
        self.write("b.py", "b")
        self.assertEqual(len(self.rels()), 2)
        self.write("c.py", "c")
        with self.assertRaises(InputError):
            self.rels()

    def test_symlinks_do_not_leave_root(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.py").write_text("s")
        (self.src / "file.py").symlink_to(outside / "secret.py")
        (self.src / "dir").symlink_to(outside)
        (self.src / "broken.py").symlink_to(self.src / "none.py")
        (self.src / "loop.py").symlink_to(self.src / "loop.py")
        inv = ingest.collect(self.src)
        self.assertEqual(inv.files, [])
        self.assertEqual(sorted(inv.skipped_links), ["broken.py", "dir", "file.py", "loop.py"])

    def test_symlinks_inside_root(self):
        self.write("real.py")
        self.write("bin/tool")
        self.write("node_modules/m.py")
        (self.src / "a_link.py").symlink_to("real.py")
        (self.src / "tool.py").symlink_to("bin/tool")
        (self.src / "dep.py").symlink_to("node_modules/m.py")
        (self.src / "up").symlink_to(self.src)
        self.assertEqual(self.rels(), ["real.py", "tool.py"])

    def test_fifo_is_not_opened(self):
        os.mkfifo(self.src / "pipe.py")
        self.assertEqual(self.rels(), [])


class ExitCodeTest(unittest.TestCase):
    def report(self, *statuses):
        report = empty_report(config.merge({}, None), started_at="", duration_s=0)
        report["findings"] = [{"status": s} for s in statuses]
        return report

    def test_codes(self):
        self.assertEqual(exit_code(self.report()), ExitCode.OK)
        self.assertEqual(exit_code(self.report("NOT_REPRODUCED", "INCONCLUSIVE")), 0)
        self.assertEqual(exit_code(self.report("INCONCLUSIVE", "REPRODUCED")), 1)
        self.assertEqual(exit_code(self.report("REPRODUCED"), stopped_early=True), 3)


if __name__ == "__main__":
    unittest.main()
