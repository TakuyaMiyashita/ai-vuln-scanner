"""手書きPoCでの一気通貫。検出段とPoC生成段の両方に FakeCLI が答える。

LLM は呼ばない。隔離は本物の bubblewrap を使うので、使えない環境では skip する。
PoC は人が書いたもので、生成の質はここでは測らない(測るのは配線と判定)。
"""
import json
import unittest
from unittest import mock

from vulnverify import payloads, sandbox
from vulnverify.payloads import Nonce

from .fake_cli import detection, poc, stream
from .test_scan import ScanTestCase

HAS_BWRAP = sandbox._which_abs("bwrap") is not None
NONCE = Nonce(("aaaaaa", "bbbbbb"))
SECRET = "vvs-testsecret0000"

# --- 対象コード ---

CMDI = '''import os


def convert(name):
    return os.system("convert " + name + " out.png")
'''

CMDI_SAFE = '''import os
import re


def convert(name):
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        raise ValueError("使えない文字が入っている")
    return os.system("convert " + name + " out.png")
'''

DESER = '''import pickle


def load_session(blob):
    return pickle.loads(blob)
'''

SQLI = '''def find_user(conn, name):
    cursor = conn.execute("SELECT id, name FROM items WHERE name = '" + name + "'")
    return cursor.fetchall()
'''

SQLI_SAFE = '''def find_user(conn, name):
    cursor = conn.execute("SELECT id, name FROM items WHERE name = ?", (name,))
    return cursor.fetchall()
'''

PATH = '''import os


def read_report(root, name):
    with open(os.path.join(root, name)) as f:
        return f.read()
'''

# execSync は終了コードが 0 でないと例外を投げるので、隔離の中に本当にある
# コマンドを使う(そうしないと良性対照が失敗して E_CONTROL_FAILED になる)
CMDI_JS = '''const cp = require("node:child_process");

function head(name) {
  return cp.execSync("cat " + name).toString();
}

module.exports = { head };
'''

# exec(コマンド文字列, callback) の普通の形。Node の exec() は内部で execFile() を
# 呼び、その引数にはプロトタイプを持たないオプションが混ざるので、フックが引数を
# 素朴に String() すると TypeError で落ちて対象の動作まで壊れる(回帰テスト)
CMDI_JS_EXEC = '''const cp = require("node:child_process");

function head(name) {
  return new Promise((resolve, reject) => {
    cp.exec("echo " + name, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout);
    });
  });
}

module.exports = { head };
'''

# 入力を例外のメッセージにそのまま載せる対象。runner が記録する例外は PoC の
# 標準エラーには出ないので、記録に入る前に伏せ字を通す必要がある(回帰テスト)
CMDI_ECHOES_INPUT = '''import os


def convert(name):
    if "printf" in name:
        raise ValueError("使えない指定: " + name)
    return os.system("convert " + name + " out.png")
'''

# 良性入力では例外を投げ、攻撃入力は素通しする対象。良性対照が成立しない
CMDI_REJECTS_BENIGN = '''import os


def convert(name):
    if name.endswith(".txt"):
        raise ValueError("テキストは変換できない")
    return os.system("convert " + name + " out.png")
'''

# --- PoC(人が書いたもの) ---

POC_ONE_ARG = '''import harness

mod = harness.target("{module}")
print(harness.invoke(mod.{symbol}, harness.payload()))
'''

POC_WITH_FIXTURE = '''import harness

mod = harness.target("{module}")
print(harness.invoke(mod.{symbol}, harness.fixture(), harness.payload()))
'''

POC_JS = '''import harness from "./harness.mjs";

const mod = await harness.target("app.js");
console.log(await harness.invoke(mod.head, harness.payload()));
'''

# 自作自演の PoC。対象を呼ばずにシンクを自分で叩くので Lint が落とす
POC_SELF_DEALING = '''import harness
import os

print(os.system("convert " + harness.payload() + " out.png"))
'''

# 例外を握り潰して正常終了する PoC。良性対照の失敗を隠してしまう
POC_SWALLOWS = '''import harness

mod = harness.target("app")
try:
    print(harness.invoke(mod.convert, harness.payload()))
except Exception:
    print("例外は無視した")
'''


def location(file, line, excerpt, symbol):
    return {"file": file, "start_line": line, "end_line": line, "symbol": symbol,
            "code_excerpt": excerpt}


def candidate_for(vuln_class, cwe, sink, source, parameter, entry_symbol):
    return {
        "vuln_class": vuln_class, "cwe": cwe, "title": "t", "sink": sink,
        "source": {"kind": "function_arg", "location": source, "parameter": parameter},
        "dataflow": [sink], "rationale": "r", "missing_or_bypassed_defense": "d",
        "confidence": "high", "preconditions": [],
        "repro_hint": {"entry_kind": "function_call", "entry_symbol": entry_symbol,
                       "argument_shape": parameter},
    }


@unittest.skipUnless(HAS_BWRAP, "bwrap がない")
class PipelineTest(ScanTestCase):
    """検出 → PoC生成 → Lint → Run S/C/N/X → 判定まで。"""

    def setUp(self):
        super().setUp()
        # ノンスと秘密値を固定し、記録に漏れていないことを確かめられるようにする
        for name, value in (("new_nonce", lambda parts=2: NONCE),
                            ("new_secret", lambda: SECRET)):
            patch = mock.patch.object(payloads, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def verify(self, source, poc_source, *extra, file="app.py", vuln_class="command_injection",
               cwe="CWE-78", sink_line=5, symbol="convert", parameter="name", attempts=1):
        """1候補を検証して finding を返す。"""
        lines = source.split("\n")
        sink = location(file, sink_line, lines[sink_line - 1].strip(), symbol)
        src = location(file, sink_line - 1, lines[sink_line - 2].strip(), symbol)
        item = candidate_for(vuln_class, cwe, sink, src, parameter, symbol)
        replies = [stream(detection(item, unit=file))]
        replies += [poc(poc_source)] * attempts
        code, report = self.scan(*extra, files=[(file, source)], replies=replies,
                                 isolation=True)
        self.assertIsNotNone(report, self.err)
        self.report = report
        finding, = report["findings"]
        return code, finding

    def poc_for(self, template, module, symbol):
        return template.format(module=module, symbol=symbol)

    def assert_no_leak(self):
        """ノンスと秘密値が記録に出ていないこと。"""
        text = json.dumps(self.report, ensure_ascii=False)
        for value in (NONCE.joined, *NONCE.parts, SECRET):
            self.assertNotIn(value, text)

    # --- コマンド注入 ---

    def test_command_injection_is_reproduced(self):
        code, finding = self.verify(CMDI, self.poc_for(POC_ONE_ARG, "app", "convert"))
        self.assertEqual((code, finding["status"], finding["reason_code"]),
                         (1, "REPRODUCED", None), finding)
        self.assertEqual(finding["evidence_level"], "strong")
        self.assertEqual(finding["reachability"], "internal_call")
        self.assertIn("隔離", finding["disclaimer"])
        attempt, = finding["attempts"]
        self.assertEqual(attempt["llm_calls"], 1)
        self.assertEqual(attempt["lint"]["violations"], [])
        self.assertTrue(attempt["runs"]["C"]["sink_reached"])     # 良性入力がシンクに届いた
        self.assertFalse(attempt["runs"]["C"]["oracle"])
        self.assertTrue(attempt["runs"]["N"]["sink_reached"])     # 攻撃入力も届いた
        self.assertFalse(attempt["runs"]["N"]["oracle"])          # 無害化すると発火しない
        fired = attempt["runs"]["X"][-1]
        self.assertTrue(fired["oracle"])
        self.assertIn(fired["canary_match"], ("exact", "prefix"))
        self.assertEqual(fired["repeat"], [True, True])
        self.assertEqual(self.report["summary"]["verified"]["REPRODUCED"], 1)
        self.assert_no_leak()

    def test_command_injection_is_not_reproduced_when_filtered(self):
        code, finding = self.verify(CMDI_SAFE, self.poc_for(POC_ONE_ARG, "app", "convert"),
                                    sink_line=8)
        self.assertEqual((code, finding["status"], finding["reason_code"]),
                         (0, "NOT_REPRODUCED", None), finding)
        self.assertIn("証明ではない", finding["disclaimer"])
        attempt, = finding["attempts"]
        self.assertTrue(attempt["runs"]["C"]["sink_reached"])
        # 全変種を流して1つも発火しなかった
        variants = {v.name for v in payloads.variants("cmdi", "python", NONCE)}
        self.assertEqual({r["variant"] for r in attempt["runs"]["X"]}, variants)
        self.assertFalse(any(r["oracle"] for r in attempt["runs"]["X"]))
        self.assert_no_leak()

    # --- そのほかのクラス ---

    def test_pickle_deserialization_is_reproduced(self):
        code, finding = self.verify(
            DESER, self.poc_for(POC_ONE_ARG, "loader", "load_session"), file="loader.py",
            vuln_class="insecure_deserialization", cwe="CWE-502", symbol="load_session",
            parameter="blob")
        self.assertEqual((code, finding["status"]), (1, "REPRODUCED"), finding)
        self.assert_no_leak()

    def test_sql_injection_through_the_fixture_is_reproduced(self):
        code, finding = self.verify(
            SQLI, self.poc_for(POC_WITH_FIXTURE, "store", "find_user"), file="store.py",
            vuln_class="sql_injection", cwe="CWE-89", sink_line=2, symbol="find_user")
        self.assertEqual((code, finding["status"]), (1, "REPRODUCED"), finding)
        self.assert_no_leak()

    def test_parameterized_query_is_not_reproduced(self):
        code, finding = self.verify(
            SQLI_SAFE, self.poc_for(POC_WITH_FIXTURE, "store", "find_user"), file="store.py",
            vuln_class="sql_injection", cwe="CWE-89", sink_line=2, symbol="find_user")
        self.assertEqual((code, finding["status"], finding["reason_code"]),
                         (0, "NOT_REPRODUCED", None), finding)
        self.assert_no_leak()

    def test_path_traversal_is_reproduced(self):
        code, finding = self.verify(
            PATH, self.poc_for(POC_WITH_FIXTURE, "reports", "read_report"), file="reports.py",
            vuln_class="path_traversal", cwe="CWE-22", symbol="read_report")
        self.assertEqual((code, finding["status"]), (1, "REPRODUCED"), finding)
        # 秘密値は出力に出るが、記録には伏せ字で入る
        self.assert_no_leak()

    def test_javascript_command_injection_is_reproduced(self):
        if sandbox.probe("bwrap")[0].node is None:
            self.skipTest("隔離の中で node が動かない")
        code, finding = self.verify(CMDI_JS, POC_JS, file="app.js", sink_line=4,
                                    symbol="head")
        self.assertEqual((code, finding["status"]), (1, "REPRODUCED"), finding)
        self.assert_no_leak()

    def test_javascript_command_injection_through_exec_with_a_callback(self):
        """exec(コマンド文字列, callback) の形でも、フックが対象を壊さずに再現する。"""
        if sandbox.probe("bwrap")[0].node is None:
            self.skipTest("隔離の中で node が動かない")
        # フックが対象を壊すと良性対照が落ちて PoC を書き直させるので、余分に答えておく
        code, finding = self.verify(CMDI_JS_EXEC, POC_JS, file="app.js", sink_line=5,
                                    symbol="head", attempts=3)
        self.assertEqual((code, finding["status"], finding["reason_code"]),
                         (1, "REPRODUCED", None), finding)
        self.assertEqual(finding["evidence_level"], "strong")
        attempt, = finding["attempts"]      # 1回目で通る(書き直しは起きない)
        # フックが落ちていれば良性対照の時点で例外になる
        self.assertEqual(attempt["runs"]["C"]["invoke_errors"], [])
        self.assertTrue(attempt["runs"]["C"]["sink_reached"])
        self.assertTrue(attempt["runs"]["N"]["sink_reached"])
        self.assertFalse(attempt["runs"]["N"]["oracle"])
        self.assertTrue(attempt["runs"]["X"][-1]["oracle"])
        self.assert_no_leak()

    def test_nonce_in_an_exception_message_is_redacted_in_the_record(self):
        """対象が入力を例外に載せても、runner が記録した例外からノンスが漏れない。"""
        code, finding = self.verify(CMDI_ECHOES_INPUT,
                                    self.poc_for(POC_ONE_ARG, "app", "convert"), sink_line=7)
        self.assertEqual((code, finding["status"], finding["reason_code"]),
                         (0, "NOT_REPRODUCED", None), finding)
        attempt, = finding["attempts"]
        errors = [r["error"] for r in attempt["runs"]["X"] if r["error"]]
        self.assertTrue(errors, attempt["runs"]["X"])       # 例外が記録に残っている
        for error in errors:
            self.assertEqual(error["type"], "ValueError")
            self.assertIn("<伏せ字>", error["message"])
        self.assert_no_leak()

    def test_control_failure_is_not_hidden_by_a_poc_that_swallows_it(self):
        """良性入力で対象が落ちたら、PoC が例外を捕まえていても対照は失敗扱い。"""
        code, finding = self.verify(CMDI_REJECTS_BENIGN, POC_SWALLOWS,
                                    "--max-poc-attempts", 2, sink_line=7, attempts=2)
        self.assertEqual((code, finding["status"], finding["reason_code"]),
                         (0, "INCONCLUSIVE", "E_CONTROL_FAILED"), finding)
        self.assertEqual(len(finding["attempts"]), 2)
        for attempt in finding["attempts"]:
            control = attempt["runs"]["C"]
            self.assertEqual(set(attempt["runs"]), {"C"})   # Run N / X には進まない
            self.assertEqual((control["exit"], control["error"]), (0, None))  # PoC は正常終了
            self.assertTrue(any("ValueError" in x for x in control["invoke_errors"]), control)
        # 2回目のプロンプトには理由コードと、握り潰された例外が入っている
        self.assertIn("E_CONTROL_FAILED", self.fake.calls[-1]["prompt"])
        self.assertIn("ValueError", self.fake.calls[-1]["prompt"])
        self.assert_no_leak()

    def test_replay_verifies_again_without_calling_the_llm(self):
        """記録があれば、検証段は再生モードでも回る。"""
        code, finding = self.verify(CMDI, self.poc_for(POC_ONE_ARG, "app", "convert"))
        self.assertEqual((code, finding["status"]), (1, "REPRODUCED"), finding)
        code, report = self.scan("--llm", "replay", files=[("app.py", CMDI)], isolation=True)
        again, = report["findings"]
        self.assertEqual((code, again["status"]), (1, "REPRODUCED"), again)
        self.assertEqual((report["run"]["llm_calls"], report["diagnostics"]["cache_hits"]), (0, 2))

    # --- 落とすべき PoC ---

    def test_self_dealing_poc_is_rejected_and_regenerated(self):
        """シンクを自分で呼ぶ PoC は Lint で落ち、直らなければ判定不能。"""
        code, finding = self.verify(CMDI, POC_SELF_DEALING, "--max-poc-attempts", 2, attempts=2)
        self.assertEqual((code, finding["status"], finding["reason_code"]),
                         (0, "INCONCLUSIVE", "E_POC_LINT"), finding)
        self.assertEqual(len(finding["attempts"]), 2)
        for attempt in finding["attempts"]:
            self.assertEqual(attempt["runs"], {})       # 実行はしない
            rules = {v.split(":")[0] for v in attempt["lint"]["violations"]}
            self.assertEqual(rules, {"forbidden-api", "missing-target"})
        # 2回目のプロンプトには理由コードが入っている
        self.assertIn("E_POC_LINT", self.fake.calls[-1]["prompt"])
        self.assertEqual(len(self.fake.calls), 3)       # 検出1回 + PoC生成2回


if __name__ == "__main__":
    unittest.main()
