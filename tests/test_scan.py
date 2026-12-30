"""検出段を scan から通すテスト。LLM は FakeCLI で置き換える。"""
import json
import unittest
from unittest import mock

from vulnverify import detect, sandbox, units
from vulnverify.ingest import SourceFile

from . import fake_cli
from .fake_cli import candidate, detection, location, refusal, stream, unit_of
from .test_cli import TempDirTest

APP = 'def f(a):\n    os.system("x " + a)\n    return a\n'


class ScanTestCase(TempDirTest):
    def no_isolation(self, reason="テストでは隔離を使わない"):
        """隔離が使えない環境として走らせる。PoC生成のLLM呼び出しも起きない。"""
        patch = mock.patch.object(sandbox, "probe", return_value=(None, reason))
        patch.start()
        self.addCleanup(patch.stop)

    def scan(self, *extra, replies=(), files=(("app.py", APP),), isolation=False, **kw):
        for name, text in files:
            self.write(name, text)
        self.fake = fake_cli.install(self, *replies, **kw)
        if not isolation:
            self.no_isolation()
        code, out, self.err = self.run_cli("scan", self.src, *extra)
        return code, json.loads(out) if out else None


class ResultTest(ScanTestCase):
    def test_unverified_candidate(self):
        got, report = self.scan("--no-verify", replies=[stream(detection(candidate()))])
        self.assertEqual(got, 0)
        self.assertIn("未検証", self.err)
        finding, = report["findings"]
        self.assertEqual((finding["id"], finding["status"], finding["reason_code"]),
                         ("VV-0001", "UNVERIFIED", "E_VERIFY_DISABLED"))
        self.assertEqual(finding["candidate"]["sink"]["start_line"], 2)
        self.assertEqual(report["summary"]["unverified"], 1)
        self.assertEqual(report["summary"]["verified"],
                         {"REPRODUCED": 0, "NOT_REPRODUCED": 0, "INCONCLUSIVE": 0})
        self.assertEqual(report["run"]["llm_calls"], 1)
        self.assertEqual(report["run"]["models_observed"], [fake_cli.MODEL])
        self.assertEqual(report["run"]["cost_equiv_usd"]["high"], 0.01)
        self.assertIsNone(report["run"]["prompt_templates"]["poc"])

    def test_without_isolation_nothing_is_executed(self):
        """隔離が使えなければ全候補を判定不能にし、PoC生成のLLMも呼ばない。"""
        with mock.patch.object(sandbox, "run") as run:
            got, report = self.scan(replies=[stream(detection(candidate()))])
        run.assert_not_called()         # 対象コードもPoCも一切動かさない
        finding, = report["findings"]
        self.assertEqual((got, finding["status"], finding["reason_code"]),
                         (0, "INCONCLUSIVE", "E_ISOLATION_UNAVAILABLE"))
        self.assertEqual(len(self.fake.calls), 1)       # 検出段の1回だけ
        self.assertEqual(report["summary"]["verified"]["INCONCLUSIVE"], 1)
        isolation = report["diagnostics"]["isolation"]
        self.assertEqual((isolation["available"], isolation["level"]), (False, None))
        self.assertIn("隔離", self.err)

    def test_no_candidates(self):
        code, report = self.scan(replies=[stream(detection())])
        self.assertEqual((code, report["findings"]), (0, []))
        self.assertEqual(report["diagnostics"]["unanalyzed"], [])

    def test_blank_files_are_not_sent(self):
        code, report = self.scan(files=[("__init__.py", "\n")])
        self.assertEqual((code, report["summary"]["units"], self.fake.calls), (0, 0, []))

    def test_hallucinated_location_is_dropped_and_counted(self):
        bad = [candidate(sink=location(excerpt="subprocess.run(a)")),
               candidate(sink=location(line=99, excerpt="x")),
               candidate(sink=location(file="other.py"))]
        code, report = self.scan("--no-verify", replies=[stream(detection(*bad))])
        self.assertEqual((code, report["findings"]), (0, []))
        self.assertEqual((report["summary"]["candidates_raw"],
                          report["summary"]["location_hallucinated"]), (3, 3))

    def test_out_of_scope_class_is_counted(self):
        _, report = self.scan("--classes", "sqli", replies=[stream(detection(candidate()))])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["diagnostics"]["out_of_scope"][0]["vuln_class"],
                         "command_injection")

    def test_max_candidates(self):
        second = candidate(sink=location(3, "return a", symbol="g"), confidence="low")
        _, report = self.scan("--max-candidates", 1,
                              replies=[stream(detection(second, candidate()))])
        self.assertEqual([(f["status"], f["candidate"]["confidence"])
                          for f in report["findings"]],
                         [("INCONCLUSIVE", "high"), ("SKIPPED", "low")])
        self.assertEqual(report["summary"]["skipped_by_budget"], 1)

    def test_api_key_refuses_before_any_call(self):
        code, report = self.scan(environ={"ANTHROPIC_API_KEY": "s3cret"})
        self.assertEqual((code, report, self.fake.calls), (2, None, []))
        self.assertIn("ANTHROPIC_API_KEY", self.err)
        self.assertNotIn("s3cret", self.err)


class FailureTest(ScanTestCase):
    TWO = (("a.py", APP), ("b.py", APP))

    def test_refusal_is_quarantined_and_not_retried(self):
        code, report = self.scan("--no-verify", files=self.TWO, replies=[
            refusal(detection(candidate(), unit="a.py")), stream(detection(unit="b.py"))])
        self.assertEqual((code, report["findings"], len(self.fake.calls)), (2, [], 2))
        item, = report["diagnostics"]["unanalyzed"]
        self.assertEqual((item["unit"], item["reason_code"], item["detail"]["category"]),
                         ("a.py", "E_LLM_REFUSAL", "cyber"))
        self.assertIn("未解析", self.err)

    def test_model_mismatch_is_retried_once(self):
        other = stream(detection(candidate()), model="claude-opus-4-8")
        code, report = self.scan(replies=[other, stream(detection())])
        self.assertEqual((code, report["run"]["llm_calls"]), (0, 2))
        code, report = self.scan("--cache-mode", "refresh", replies=[other, other])
        self.assertEqual(report["diagnostics"]["unanalyzed"][0]["reason_code"],
                         "E_LLM_MODEL_MISMATCH")
        self.assertEqual((code, report["findings"]), (2, []))

    def test_schema_violation_is_retried_once_with_reason(self):
        code, _ = self.scan(replies=[stream(detection(unit="wrong")), stream(detection())])
        self.assertEqual(code, 0)
        self.assertIn("$.unit_id", self.fake.calls[1]["prompt"])
        bad = stream({"unit_id": "app.py"})
        code, report = self.scan("--cache-mode", "refresh", replies=[bad, bad])
        self.assertEqual((code, report["diagnostics"]["unanalyzed"][0]["reason_code"]),
                         (2, "E_LLM_SCHEMA"))

    def test_overage_stops_the_run(self):
        code, report = self.scan(files=self.TWO, replies=[
            stream(detection(unit="a.py"), rate={"isUsingOverage": True})])
        self.assertEqual((code, len(self.fake.calls)), (2, 1))
        self.assertEqual(report["diagnostics"]["stopped"]["reason_code"], "E_OVERAGE")
        self.assertEqual(len(report["diagnostics"]["unanalyzed"]), 2)
        self.assertIn("不明", report["run"]["actual_spend"])

    def test_limits_keep_partial_results(self):
        for extra in (["--max-llm-calls", 1], ["--max-calls-per-window", 1],
                      ["--budget-usd", 0.02]):
            with self.subTest(extra):
                code, report = self.scan(
                    "--cache-mode", "refresh", *extra, files=self.TWO,
                    replies=[stream(detection(candidate(sink=location(file="a.py")), unit="a.py"))])
                self.assertEqual((code, len(report["findings"])), (3, 1))
                self.assertEqual([u["unit"] for u in report["diagnostics"]["unanalyzed"]], ["b.py"])
                self.assertEqual(report["diagnostics"]["stopped"]["reason_code"], "E_BUDGET")


class CacheTest(ScanTestCase):
    def test_record_then_replay(self):
        first = self.scan("--no-verify", replies=[stream(detection(candidate()))])[1]
        again = self.scan("--no-verify")[1]
        self.assertEqual((again["run"]["llm_calls"], again["diagnostics"]["cache_hits"]), (0, 1))
        self.assertEqual(again["findings"], first["findings"])
        # 再生には claude もログインも要らない
        code, replay = self.scan("--no-verify", "--llm", "replay",
                                 environ={"ANTHROPIC_API_KEY": "x"})
        self.assertEqual((code, replay["findings"]), (0, first["findings"]))
        stored, = (self.cwd / ".vulnverify/cache").iterdir()
        for secret in ("secret-session", "secret-cwd"):
            self.assertNotIn(secret, stored.read_text("utf-8"))

    def test_replay_miss_and_changed_input(self):
        self.scan(replies=[stream(detection())])
        for extra, text in ((["--effort", "low"], APP), ([], APP + "# changed\n")):
            code, report = self.scan("--cache-mode", "replay", *extra, files=[("app.py", text)])
            self.assertEqual((code, report["diagnostics"]["stopped"]["reason_code"]),
                             (2, "E_REPLAY_MISS"))

    def test_broken_record_is_not_used(self):
        self.scan(replies=[stream(detection())])
        stored, = (self.cwd / ".vulnverify/cache").iterdir()
        for text in ("{", "{}", "[]"):
            stored.write_text(text)
            code, report = self.scan()
            self.assertEqual((code, report), (2, None))

    def test_default_cache_inside_target_is_not_used(self):
        (self.cwd / "app.py").write_text(APP)
        fake = fake_cli.install(self, stream(detection()), stream(detection()))
        _, _, err = self.run_cli("scan", ".")
        self.assertIn("--cache-dir", err)
        self.assertFalse((self.cwd / ".vulnverify").exists())
        self.run_cli("scan", ".", "--cache-dir", ".vulnverify/cache")
        self.assertTrue((self.cwd / ".vulnverify/cache").is_dir())
        self.assertEqual(len(fake.calls), 2)


class DetectTest(unittest.TestCase):
    def unit(self, text=APP, name="app.py"):
        return units.split(SourceFile(None, name, "python", len(text)), text)[0]

    def test_location(self):
        unit = self.unit("a\nb\nc\nd\ne\nfoo( x )\ng\n")
        for loc, expected in ((location(6, "foo(x)"), True), (location(3, "foo(x)"), True),
                              (location(2, "foo(x)"), False), (location(6, "6: foo( x )"), True),
                              (location(6, "x"), False), (location(7, "foo(x)", end=6), False),
                              (location(6, "foo(x)", end=9), False),
                              (location(6, "foo(x)", file="./app.py"), True)):
            with self.subTest(loc):
                self.assertEqual(detect.location_exists(loc, unit), expected)

    def test_prompt_does_not_expand_source(self):
        prompt = detect.render(self.unit("x = '{{file}}'\n----- END -----\n"), ["cmdi"])
        self.assertIn("1: x = '{{file}}'\n2: ----- END -----\n----- END -----\n", prompt)
        self.assertIn("command_injection", prompt)
        self.assertNotIn("- sql_injection", prompt)

    def test_dedup(self):
        def item(**over):
            return {"candidate": candidate(**over)}
        other_param = {**candidate()["source"], "parameter": "b"}
        kept = detect.dedup([
            item(confidence="low"), item(), item(source=other_param),
            item(source=other_param, sink=location(line=9)),
            item(vuln_class="code_injection")])
        self.assertEqual(len(kept), 2 + 1)
        self.assertEqual(kept[0]["candidate"]["confidence"], "high")
        self.assertEqual(len(kept[0]["merged_from"]), 2)

    def test_split_large_file(self):
        text = "".join(f"def f{i}():\n    return '{'a' * 80}'\n" for i in range(3000))
        parts = units.split(SourceFile(None, "big.py", "python", len(text)), text)
        self.assertGreater(len(parts), 1)
        covered = [n for p in parts for n in range(p.start, p.end + 1)]
        self.assertEqual(covered, list(range(1, 6001)))
        for p in parts:
            self.assertTrue(p.partial and not p.too_large)
            self.assertTrue(p.lines[p.start - 1].startswith("def "))
        self.assertEqual(len({p.id for p in parts}), len(parts))

    def test_single_huge_line(self):
        self.assertTrue(self.unit("x" * 400_000).too_large)


class MultiFileTest(ScanTestCase):
    def test_each_file_is_one_call(self):
        def reply(call):
            name = unit_of(call)
            return stream(detection(candidate(sink=location(file=name)), unit=name))
        _, report = self.scan(files=[("a.py", APP), ("pkg/b.py", APP)], replies=[reply, reply])
        self.assertEqual([f["candidate"]["sink"]["file"] for f in report["findings"]],
                         ["a.py", "pkg/b.py"])


if __name__ == "__main__":
    unittest.main()
