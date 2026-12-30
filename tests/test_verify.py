"""判定の決定表、ペイロード、オラクルの単体テスト。隔離もLLMも使わない。"""
import posixpath
import unittest
from urllib.parse import unquote

from vulnverify import payloads, verify
from vulnverify.payloads import Nonce
from vulnverify.verify import Evidence, verdict

from .fake_cli import candidate
from .test_scan import APP


class VerdictTest(unittest.TestCase):
    """設計の決定表。上から評価し、迷ったら判定不能に倒す。"""

    def assert_verdict(self, expected, **over):
        self.assertEqual(verdict(Evidence(**over)), expected, over)

    def test_all_ok_reproduced(self):
        # 2回とも発火し、Run N でペイロードのシンク到達も記録できていれば strong
        self.assert_verdict(("REPRODUCED", None, "strong"),
                            fired=True, neutral_sink_payload=True, control_sink_reached=True)

    def test_reproduced_without_hooks_is_medium(self):
        self.assert_verdict(("REPRODUCED", None, "medium"), fired=True, hooks=False)
        # フックはあるのに Run N でシンク到達を記録できなかった場合も medium
        self.assert_verdict(("REPRODUCED", None, "medium"),
                            fired=True, neutral_sink_payload=False)

    def test_not_reproduced_needs_sink_evidence(self):
        self.assert_verdict(("NOT_REPRODUCED", None, "strong"), control_sink_reached=True)
        self.assert_verdict(("NOT_REPRODUCED", None, "medium"), hooks=False)
        # シンクに届いた形跡がなければ「再現しなかった」とは言わない
        self.assert_verdict(("INCONCLUSIVE", "E_SINK_NOT_REACHED", None),
                            control_sink_reached=False)
        # 変種を流し切っていなければ同様
        self.assert_verdict(("INCONCLUSIVE", "E_SINK_NOT_REACHED", None),
                            control_sink_reached=True, all_variants_ran=False)

    def test_each_reason_code(self):
        for over, code in (
            ({"isolation": False}, "E_ISOLATION_UNAVAILABLE"),
            ({"adapter": False}, "E_NO_ADAPTER"),
            ({"class_supported": False}, "E_CLASS_UNVERIFIABLE"),
            ({"within_budget": False}, "E_BUDGET"),
            ({"self_test_ok": False}, "E_ORACLE_SELFTEST"),
            ({"no_proc": True}, "E_SANDBOX_NO_PROC"),
            ({"env_deps": True}, "E_ENV_DEPS"),
            ({"poc_syntax": False}, "E_POC_SYNTAX"),
            ({"lint_ok": False}, "E_POC_LINT"),
            ({"target_invoked": False}, "E_TARGET_NOT_INVOKED"),
            ({"control_ok": False}, "E_CONTROL_FAILED"),
            ({"control_oracle": True}, "E_CONTROL_FIRED"),
            ({"neutral_oracle": True}, "E_ORACLE_WITHOUT_SINK"),
            ({"resource": True}, "E_RESOURCE"),
            ({"repeat_agreed": False}, "E_FLAKY"),
            ({"control_sink_reached": False}, "E_SINK_NOT_REACHED"),
        ):
            with self.subTest(code):
                self.assert_verdict(("INCONCLUSIVE", code, None), **over)

    def test_precedence(self):
        """前の段で起きたことを、後ろの段の理由で隠さない。"""
        # 環境が足りない分は PoC を直しても変わらないので、PoC 起因より先に出す
        self.assert_verdict(("INCONCLUSIVE", "E_SANDBOX_NO_PROC", None),
                            no_proc=True, env_deps=True, poc_syntax=False, lint_ok=False)
        self.assert_verdict(("INCONCLUSIVE", "E_ENV_DEPS", None),
                            env_deps=True, lint_ok=False, target_invoked=False)
        # 良性対照で発火したら、無害化の結果より先に判定不能
        self.assert_verdict(("INCONCLUSIVE", "E_CONTROL_FIRED", None),
                            control_oracle=True, neutral_oracle=True, fired=True)
        # 発火していても、無害化で発火するなら観測経路を信用しない
        self.assert_verdict(("INCONCLUSIVE", "E_ORACLE_WITHOUT_SINK", None),
                            neutral_oracle=True, fired=True)
        # 時間切れ・シグナル終了を「再現しなかった」と読ませない
        self.assert_verdict(("INCONCLUSIVE", "E_RESOURCE", None),
                            resource=True, control_sink_reached=True)
        # 2回目で発火しなければフレーキー。REPRODUCED にしない
        self.assert_verdict(("INCONCLUSIVE", "E_FLAKY", None), fired=True, repeat_agreed=False)

    def test_existence_alone_is_medium(self):
        self.assert_verdict(("REPRODUCED", None, "medium"),
                            fired=True, existence_only=True, neutral_sink_payload=True)

    def test_environment_gap_is_not_read_as_not_reproduced(self):
        self.assert_verdict(("INCONCLUSIVE", "E_ENV_DATA", None),
                            env_gap=True, control_sink_reached=True)
        # 発火したなら、足りないものがあっても再現は再現
        self.assert_verdict(("REPRODUCED", None, "strong"),
                            env_gap=True, fired=True, neutral_sink_payload=True)

    def test_every_status_has_a_disclaimer(self):
        for status in ("REPRODUCED", "NOT_REPRODUCED", "INCONCLUSIVE", "SKIPPED", "UNVERIFIED"):
            self.assertIn(status, verify.DISCLAIMER)
            self.assertTrue(verify.DISCLAIMER[status])


class PayloadTest(unittest.TestCase):
    def setUp(self):
        self.nonce = Nonce(("aaaaaa", "bbbbbb"))

    def all_variants(self):
        for language, kinds in payloads.SUPPORTED.items():
            for kind in sorted(kinds):
                for variant in payloads.variants(kind, language, self.nonce):
                    yield language, kind, variant

    def test_joined_nonce_is_never_in_the_payload(self):
        """連結済みのノンスは、対象がペイロードを解釈したときにだけ生まれる。"""
        for language, kind, variant in self.all_variants():
            if kind == "ssrf":
                continue    # ssrf のオラクルは待ち受け到達だけで、文字列一致では判定しない
            with self.subTest((language, kind, variant.name)):
                self.assertNotIn(self.nonce.joined, variant.payload)

    def test_variant_names_are_unique(self):
        for language, kinds in payloads.SUPPORTED.items():
            for kind in sorted(kinds):
                variants = payloads.variants(kind, language, self.nonce)
                names = [v.name for v in variants]
                self.assertEqual(len(set(names)), len(names), (language, kind))
                self.assertGreaterEqual(len(variants), 2, (language, kind))

    def test_command_injection_variants(self):
        variants = {v.name: v.payload for v in payloads.variants("cmdi", "python", self.nonce)}
        self.assertEqual(set(variants), {
            "semicolon", "semicolon_bare", "and", "pipe", "subshell", "backtick",
            "single_quote_break", "double_quote_break", "newline"})
        for name, payload in variants.items():
            with self.subTest(name):
                # シェルが連結して初めてノンスになる形で、書き込み先は環境変数から引く
                self.assertIn("$CANARY_DIR", payload)
                self.assertIn("aaaaaa bbbbbb", payload)
        self.assertTrue(variants["semicolon"].endswith("#"))
        self.assertFalse(variants["semicolon_bare"].endswith("#"))

    def test_code_injection_variants_differ_by_language(self):
        python = {v.name for v in payloads.variants("codeinj", "python", self.nonce)}
        js = {v.name for v in payloads.variants("codeinj", "javascript", self.nonce)}
        self.assertIn("stmt_exec", python)          # exec / compile にだけ通る文の形
        self.assertNotIn("stmt_exec", js)
        self.assertIn("expr_require_fs", js)

    def test_sql_injection_variants_cover_quotes_and_columns(self):
        names = {v.name for v in payloads.variants("sqli", "python", self.nonce)}
        self.assertEqual(names, {f"{q}_{n}col" for q in ("quote", "bare") for n in (1, 2, 3)})
        for variant in payloads.variants("sqli", "python", self.nonce):
            self.assertIn("__vv_secret", variant.payload)

    def test_path_variants_point_outside_the_root(self):
        for variant in payloads.variants("path", "python", self.nonce):
            with self.subTest(variant.name):
                self.assertIn("vv-secret.txt", variant.payload)
        names = {v.name for v in payloads.variants("path", "python", self.nonce)}
        self.assertEqual(names, {"depth1", "depth2", "depth3", "deep", "dotdot_slash",
                                 "urlencoded", "absolute"})

    def test_deep_path_variants_reach_the_secret_from_any_directory(self):
        """対象のディレクトリの深さが分からなくても届く。守られたルートの中には置かない。"""
        secret = f"{payloads.OUTSIDE_DIR}/{payloads.SECRET_FILE_NAME}"
        self.assertFalse(secret.startswith("/work"))
        variants = {v.name: v.payload for v in payloads.variants("path", "python", self.nonce)}
        reached = {
            "deep": variants["deep"],
            "dotdot_slash": variants["dotdot_slash"].replace("../", ""),
            "urlencoded": unquote(variants["urlencoded"]),
        }
        for base in ("/work", "/work/data", "/work/a/b/c", "/srv/www"):
            for name, payload in reached.items():
                with self.subTest((base, name)):
                    self.assertEqual(posixpath.normpath(f"{base}/{payload}"), secret)
            self.assertEqual(posixpath.join(base, variants["absolute"]), secret)

    def test_ssrf_variants_need_the_port(self):
        for variant in payloads.variants("ssrf", "python", self.nonce):
            self.assertIn("{port}", variant.payload)

    def test_unknown_class(self):
        with self.assertRaises(ValueError):
            payloads.variants("xss", "python", self.nonce)

    def test_benign_values(self):
        for kind in payloads.KINDS:
            self.assertTrue(payloads.benign(kind))
        self.assertEqual(payloads.benign("codeinj"), "1+1")
        self.assertEqual(payloads.benign("sqli"), "alice")
        self.assertEqual(payloads.benign("path"), payloads.BENIGN_FILE_NAME)
        self.assertIn("{port}", payloads.benign("ssrf"))

    def test_classes_and_oracles_line_up(self):
        self.assertEqual(set(payloads.KIND_OF_CLASS.values()), set(payloads.KINDS))
        self.assertEqual(set(payloads.ORACLE), set(payloads.KINDS))
        # JS で未対応にしたクラスは、言語別の一覧からも外れている
        self.assertEqual(set(payloads.KINDS) - payloads.SUPPORTED["javascript"],
                         {"sqli", "deser"})

    def test_nonce_is_random_and_split(self):
        nonce = payloads.new_nonce()
        self.assertEqual(len(nonce.parts), 2)
        self.assertNotEqual(nonce.parts[0], nonce.parts[1])
        self.assertNotEqual(payloads.new_nonce().joined, nonce.joined)
        self.assertTrue(payloads.new_secret().startswith("vvs-"))


class OracleTest(unittest.TestCase):
    def setUp(self):
        self.nonce = Nonce(("aaaaaa", "bbbbbb"))

    def test_canary_match(self):
        for content, expected in (
            ("aaaaaabbbbbb", ("exact", "")),
            # ペイロードの後ろに元のコマンドの残りが続くと、printf がそれも書く
            ("aaaaaabbbbbb out.png", ("prefix", " out.png")),
            ("aaaaaabbbbb", (None, "")),
            ("xaaaaaabbbbbb", (None, "")),         # 前方一致なので、頭に何か付いたら不発火
            ("aaaaaa", (None, "")),
            ("", (None, "")),
        ):
            with self.subTest(content):
                self.assertEqual(payloads.match_canary(content, self.nonce), expected)

    def test_canary_rest_is_escaped_and_short(self):
        kind, rest = payloads.match_canary(self.nonce.joined + "a\nb" + "x" * 200, self.nonce)
        self.assertEqual(kind, "prefix")
        self.assertNotIn("\n", rest)
        self.assertLessEqual(len(rest), 70)

    def test_found_secret(self):
        self.assertTrue(payloads.found_secret("vvs-1", "", "note vvs-1 here", ""))
        self.assertFalse(payloads.found_secret("vvs-1", "", "", ""))
        self.assertFalse(payloads.found_secret("vvs-1", None, "vvs-"))

    def test_redaction_hides_the_parts_too(self):
        hidden = payloads.secrets_of(self.nonce, "vvs-123")
        text = f"{self.nonce.joined} aaaaaa bbbbbb vvs-123"
        redacted = payloads.redact(text, hidden)
        for value in ("aaaaaa", "bbbbbb", "vvs-123", self.nonce.joined):
            self.assertNotIn(value, redacted)
        self.assertEqual(payloads.redact("そのまま", hidden), "そのまま")

    def test_redaction_without_secret(self):
        self.assertEqual(len(payloads.secrets_of(self.nonce, None)), 3)


class InvokeErrorTest(unittest.TestCase):
    """harness.invoke が記録した例外の取り出し。PoC が握り潰しても残る。"""

    def test_no_errors(self):
        self.assertEqual(verify.invoke_errors({}), [])
        self.assertEqual(verify.invoke_errors({"invokes": None}), [])
        self.assertEqual(verify.invoke_errors({"invokes": [{"fn": "f", "error": None}]}), [])

    def test_errors_are_collected_in_order(self):
        data = {"invokes": [{"fn": "f", "error": "ValueError: だめ"},
                            {"fn": "g", "error": None},
                            {"fn": "h", "error": "TypeError: これもだめ"}]}
        self.assertEqual(verify.invoke_errors(data),
                         ["ValueError: だめ", "TypeError: これもだめ"])


class WorkDirTest(unittest.TestCase):
    def test_import_name(self):
        for rel, expected in (("app.py", "app"), ("src/app.py", "src.app"),
                              ("pkg/__init__.py", "pkg"), ("a/b/c.py", "a.b.c")):
            self.assertEqual(verify.import_name(rel), expected)

    def test_env_problem(self):
        own = {"app", "src"}
        self.assertEqual(verify.env_problem("FileNotFoundError: /proc/self/stat", own), "no_proc")
        self.assertEqual(
            verify.env_problem("ModuleNotFoundError: No module named 'flask'", own), "deps")
        self.assertEqual(
            verify.env_problem("Cannot find module 'express'", own), "deps")
        # 対象モジュール自身が読めないのは PoC 起因として扱う(再生成で直り得る)
        self.assertIsNone(verify.env_problem("ModuleNotFoundError: No module named 'app'", own))
        self.assertIsNone(verify.env_problem("ModuleNotFoundError: No module named 'harness'", own))
        self.assertIsNone(verify.env_problem("", own))


class PromptTest(unittest.TestCase):
    def unit(self, text):
        from vulnverify.ingest import SourceFile
        from vulnverify import units as unitlib
        return unitlib.split(SourceFile(None, "app.py", "python", len(text)), text)[0]

    def item(self):
        return {"id": "VV-0001", "language": "python", "candidate": candidate()}

    def test_prompt_does_not_expand_source(self):
        unit = self.unit("x = '{{file}}'\n" + APP)
        prompt = verify.render(self.item(), unit, "cmdi", "python", "app")
        self.assertIn("1: x = '{{file}}'", prompt)
        self.assertIn('"VV-0001"', prompt)
        self.assertIn("import harness", prompt)
        self.assertNotIn("{{", prompt.replace("{{file}}", ""))

    def test_prompt_is_language_and_class_specific(self):
        unit = self.unit(APP)
        python = verify.render(self.item(), unit, "cmdi", "python", "app")
        js = verify.render({**self.item(), "language": "javascript"}, unit, "cmdi", "javascript",
                           None)
        self.assertIn("os.system", python)
        self.assertNotIn("child_process", python)
        self.assertIn("child_process", js)
        self.assertIn("harness.mjs", js)

    def test_long_source_is_marked_as_truncated(self):
        unit = self.unit("x = 1\n" * (verify.MAX_PROMPT_LINES + 10))
        prompt = verify.render(self.item(), unit, "cmdi", "python", "app")
        self.assertIn(f"先頭{verify.MAX_PROMPT_LINES}行", prompt)
        self.assertNotIn(f"{verify.MAX_PROMPT_LINES + 1}: ", prompt)

    def test_feedback_mentions_the_reason(self):
        from vulnverify.lint import Violation
        text = verify.feedback_text("E_POC_LINT", [Violation("harness", 3, "だめ")], "stderr の末尾")
        self.assertIn("E_POC_LINT", text)
        self.assertIn("harness (3行目): だめ", text)
        self.assertIn("stderr の末尾", text)

    def test_feedback_says_how_to_fix_the_call(self):
        self.assertIn("harness.invoke(client.post",
                      verify.feedback_text("E_TARGET_NOT_INVOKED", [], ""))
        self.assertIn("base64", verify.feedback_text("E_SINK_NOT_REACHED", [], ""))


if __name__ == "__main__":
    unittest.main()
