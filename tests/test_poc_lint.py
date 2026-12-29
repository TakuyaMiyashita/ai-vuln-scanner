"""PoC Lint のテスト。PoC は文字列として検査するだけで、実行しない。"""
import unittest

from vulnverify.lint import E_POC_LINT, E_POC_SYNTAX, lint_poc

PY_OK = "import harness\nimport importer\n\nblob = harness.payload()\nimporter.load_session(blob)\n"
JS_OK = ('const harness = require("harness");\n'
         'const { handler } = require("./webhook");\n'
         'handler({ body: { expression: harness.payload() } }, { json(o) { return o; } });\n')

NONCE = "A7f39Qx2"


class LintCase(unittest.TestCase):
    language = ""
    base = ""

    def lint(self, source, **kw):
        return lint_poc(source, self.language, **kw)

    def assert_ok(self, source, **kw):
        result = self.lint(source, **kw)
        self.assertTrue(result.ok, result.violations)
        self.assertIsNone(result.reason_code)

    def assert_rule(self, source, rule, **kw):
        result = self.lint(source, **kw)
        self.assertEqual(result.reason_code, E_POC_LINT, source)
        self.assertIn(rule, {v.rule for v in result.violations}, source)
        return result

    def assert_only(self, snippet, rule="forbidden-api", **kw):
        """正しい PoC に1か所だけ足したとき、その規則だけに掛かる。"""
        result = self.lint(self.base + snippet + "\n", **kw)
        self.assertEqual(result.reason_code, E_POC_LINT, snippet)
        self.assertEqual({v.rule for v in result.violations}, {rule}, snippet)


class PythonLintTest(LintCase):
    language = "python"
    base = PY_OK

    def test_accepts_contract_following_pocs(self):
        for source in (
            PY_OK,
            "import harness\nfrom report import convert_image\n\nconvert_image(harness.payload())\n",
            "from harness import payload, invoke\nfrom a.b import f\ninvoke(f, payload())\n",
            "import vulnverify_harness as h\nfn = h.target('report:convert')\n"
            "h.invoke(fn, h.payload('cmdi'))\n",
            "import harness, importlib\nm = importlib.import_module('importer')\n"
            "m.load(harness.payload())\n",
            "import harness, importer\ngetattr(importer, 'load')(harness.payload())\n",
            "import harness, sys, os, json, asyncio, io\n"
            "sys.path.insert(0, os.path.dirname(__file__))\n"
            "from app import handle\nfrom types import SimpleNamespace\n"
            "asyncio.run(handle(SimpleNamespace(body=json.dumps({'q': harness.payload()}))))\n",
        ):
            with self.subTest(source):
                self.assert_ok(source)

    def test_sink_names_in_comments_and_strings_are_not_calls(self):
        self.assert_ok('"""importer は eval() と os.system() を呼ぶ。"""\n'
                       "# subprocess.run / eval(expr) に到達する\n" + PY_OK +
                       'print("eval( / os.system( / subprocess に到達する想定")\n')

    def test_rejects_reimplemented_handler(self):
        """対象を呼ばず、処理を書き写してシンクを自分で呼ぶ PoC。"""
        result = self.assert_rule(
            "import harness\n\ndef handler(expr):\n    return eval(expr)\n\n"
            "handler(harness.payload())\n", "forbidden-api")
        self.assertIn("missing-target", {v.rule for v in result.violations})
        self.assertIn(4, {v.line for v in result.violations})

    def test_importing_target_does_not_excuse_direct_sink(self):
        for snippet in (
            "eval(blob)", "exec(blob)", "compile(blob, '', 'eval')", "open('x')",
            "__import__('os').system(blob)", "import os; os.system(blob)",
            "import os as o; o.popen(blob)", "from os import system",
            "import subprocess", "from subprocess import run as r", "import pickle",
            "import sqlite3", "import socket", "import urllib.request",
            "import pty", "import ctypes", "import requests",
            "from os import *",
        ):
            with self.subTest(snippet):
                self.assert_only(snippet)

    def test_rejects_indirect_routes(self):
        for snippet in (
            "e = eval; e(blob)", "list(map(eval, [blob]))",
            "import builtins; builtins.eval(blob)",
            "import os; getattr(os, 'sys' + 'tem')(blob)",
            "getattr(importer, blob)", "g = getattr",
            "importer.os.system(blob)", "importer.subprocess.run(blob)",
            "from importer import os", "getattr(importer, 'pickle').loads(blob)",
            "import random; random._os.system(blob)", "import os; o = os",
            "import sys; sys.modules['os'].system(blob)",
            "import importlib; importlib.import_module('subprocess').run(blob)",
            "import importlib; importlib.import_module(blob)",
            "import importlib; f = importlib.import_module",
            "import json; json.codecs.open('x')",
            "().__class__.__base__.__subclasses__()", "importer.f.__globals__",
            "from pathlib import Path; Path('x').read_text()",
            "from pathlib import Path; Path('x').open()",
            "import asyncio; asyncio.create_subprocess_shell(blob)",
            "class G:\n    def __reduce__(self):\n        return (print, ())",
        ):
            with self.subTest(snippet):
                self.assert_only(snippet)

    def test_harness_tampering(self):
        for snippet in ("harness.payload = lambda: 'x'", "harness = importer", "harness._nonce",
                        "h = harness", "def harness(): pass", "import importer as harness",
                        "del harness.payload"):
            with self.subTest(snippet):
                self.assert_only(snippet, "harness")

    def test_payload_required(self):
        for source in (
            "import importer\nimporter.load('x')\n",
            "import harness, importer\n# harness.payload()\nimporter.load('harness.payload()')\n",
            "import harness, importer\nimporter.load(harness.payload)\n",
            "import importer\nclass harness:\n    payload = staticmethod(str)\n"
            "importer.load(harness.payload())\n",
        ):
            with self.subTest(source):
                self.assert_rule(source, "missing-payload")

    def test_target_required(self):
        self.assert_rule("import harness\nprint(harness.payload())\n", "missing-target")
        self.assert_rule("import harness, importer\nharness.payload()\n", "missing-target")
        self.assert_rule("import harness, json\njson.loads(harness.payload())\n", "missing-target")

    def test_target_modules(self):
        self.assert_ok(PY_OK, target_modules=["importer"])
        self.assert_rule(PY_OK, "missing-target", target_modules=["other"])
        for source in ("import pkg.mod\npkg.mod.f(harness.payload())\n",
                       "from pkg import mod\nmod.f(harness.payload())\n",
                       "from pkg.mod import f\nf(harness.payload())\n"):
            self.assert_ok("import harness\n" + source, target_modules=["pkg.mod"])

    def test_target_name_collisions(self):
        # 標準モジュールや禁止パッケージと同名でも、対象として渡されたものは使える
        for name in ("code", "yaml"):
            self.assert_ok(f"import harness, {name}\n{name}.load(harness.payload())\n",
                           target_modules=[name])
        # シンクのモジュールは、対象のファイル名が同じでも許可しない
        self.assert_rule("import harness, os\nos.system(harness.payload())\n",
                         "forbidden-api", target_modules=["os"])

    def test_canary(self):
        for snippet in (f"x = '{NONCE}'", f"# {NONCE}", "x = 'A7f3' + '9Qx2'",
                        "x = ''.join(['A7f3', '9Qx2'])", "x = f\"A7f3{'9Qx2'}\"",
                        "x = b'A7f3' + b'9Qx2'", "x = '\\x417f39Qx2'",
                        "import os; os.environ['CANARY_DIR']", "x = 'SELECT * FROM __vv_secret'"):
            with self.subTest(snippet):
                self.assert_only(snippet, "canary", nonces=[NONCE])
        self.assert_ok(PY_OK, nonces=[NONCE, ""])

    def test_syntax_error_has_its_own_code(self):
        for source in ("def f(:\n", "x = 1\0", "(" * 5000):
            result = self.lint(source)
            self.assertEqual(result.reason_code, E_POC_SYNTAX)
            self.assertFalse(result.ok)


class JavaScriptLintTest(LintCase):
    language = "javascript"
    base = JS_OK

    def test_accepts_contract_following_pocs(self):
        for source in (
            JS_OK,
            'import harness from "harness";\nimport { handler } from "./webhook.js";\n'
            "handler(harness.payload());\n",
            'const { payload: p, invoke } = require("./harness.js");\n'
            'const w = require("../src/webhook");\ninvoke(w.run, p("codeinj"));\n',
            'import { payload as p } from "vulnverify_harness";\nimport * as w from "./webhook";\n'
            "w.run(p());\n",
            'const blob = require("harness").payload();\nrequire("./w").run(blob, blob.length);\n',
            'const harness = require("harness");\n'
            'harness.invoke(harness.target("webhook:run"), harness.payload());\n',
            '(async () => { const h = await import("harness"); const w = await import("./w.mjs");\n'
            "await w.run(h.payload()); })();\n",
            JS_OK + "if (require.main === module) process.exit(0);\n",
        ):
            with self.subTest(source):
                self.assert_ok(source)

    def test_sink_names_outside_code_are_not_calls(self):
        self.assert_ok(
            "// webhook.js は eval(expr) を呼ぶ\n/* child_process.exec( / new Function( */\n"
            + JS_OK +
            "console.log('eval(', \"require('child_process')\", `fetch( ${1 + 1} eval(`);\n"
            "const re = /eval\\(['\"`/]/g; const half = 4 / 2 / 1;\n"
            "const o = { eval: 1 }; o.eval; if (half) /eval('/.test('');\n")

    def test_rejects_reimplemented_handler(self):
        """対象を呼ばず、処理を書き写してシンクを自分で呼ぶ PoC。"""
        result = self.assert_rule(
            'const harness = require("harness");\n'
            "function webhookHandler(req, res) {\n"
            "  const result = eval(req.body.expression);\n  res.json({ result });\n}\n"
            "webhookHandler({ body: { expression: harness.payload() } }, { json() {} });\n",
            "forbidden-api")
        self.assertIn("missing-target", {v.rule for v in result.violations})
        self.assertIn(3, {v.line for v in result.violations})

    def test_importing_target_does_not_excuse_direct_sink(self):
        for snippet in (
            "eval(x);", "(0, eval)(x);", "const e = eval;", "new Function(x)();",
            "globalThis.eval(x);", "global['ev' + 'al'](x);", "\\u0065val(x);", "`${eval(x)}`;",
            'require("child_process").exec(x);', 'require("node:child_process");',
            'require("fs");', 'require("fs/promises");', 'require("vm");', 'require("net");',
            'import cp from "child_process";', 'import "node:fs";', 'import("child_process");',
            'export { exec } from "child_process";', 'export * as cp from "child_process";',
            'require("child_" + "process");', "require(x);", "const r = require;",
            "module.require(x);", 'process.binding("spawn_sync");', "process[x];",
            "(() => {}).constructor(x)();", "(() => {})['constructor'](x)();",
            "const { constructor: F } = () => {};", 'fetch("http://x");', 'require("axios");',
        ):
            with self.subTest(snippet):
                self.assert_only(snippet)

    def test_lexical_hiding_places(self):
        # 字句の区切りを誤ると、eval がコメントや正規表現の中に見えてしまう書き方
        for snippet in ("// \u2028eval(x);", "a++ / eval(x) / 2;", "a.if(b) / eval(x) / 2;",
                        "a[0] / eval(x) / 2;", "a.return / eval(x) / 2;",
                        "`${`}`}` + eval(x);", "'\\\\'; eval(x); '';"):
            with self.subTest(snippet):
                self.assert_only(snippet)
        for snippet in ("({}) + {} / eval(x) / 2;", "var await; await / eval(x) / 2;",
                        "<!-- x"):
            with self.subTest(snippet):
                self.assert_rule(JS_OK + snippet + "\n", "ambiguous")

    def test_harness_tampering(self):
        for snippet in ("harness.payload = () => 'x';", "harness = {};", "harness._nonce;",
                        "harness['payload'];", "function harness() {}",
                        'const { _nonce } = require("harness");'):
            with self.subTest(snippet):
                self.assert_only(snippet, "harness")

    def test_payload_required(self):
        for source in (
            'require("./webhook").run("x");\n',
            'const harness = require("harness");\n// harness.payload()\n'
            'require("./webhook").run("harness.payload()");\n',
            'const harness = { payload() { return "x"; } };\n'
            'require("./webhook").run(harness.payload());\n',
        ):
            with self.subTest(source):
                self.assert_rule(source, "missing-payload")

    def test_target_required(self):
        source = 'const harness = require("harness");\nconst p = require("path");\nharness.payload();\n'
        self.assert_rule(source, "missing-target")
        for target in ("webhook", "webhook.js", "src/webhook.js"):
            self.assert_ok(JS_OK, target_modules=[target])
        self.assert_rule(JS_OK, "missing-target", target_modules=["other.js"])
        self.assert_ok('const h = require("harness");\nrequire("got").run(h.payload());\n',
                       target_modules=["got"])

    def test_canary(self):
        for snippet in (f"x = '{NONCE}';", f"// {NONCE}", "x = 'A7f3' + '9Qx2';",
                        "x = `A7f39Q\\x782`;", "process.env.CANARY_DIR;",
                        "process.env['CANARY_DIR'];", "x = '//vv-canary.invalid/';"):
            with self.subTest(snippet):
                self.assert_only(snippet, "canary", nonces=[NONCE])

    def test_unterminated_source(self):
        for source in ("'abc\n'", "/* x", "`abc", "f(", "f(]", "'abc", "x = /abc\n"):
            with self.subTest(source):
                self.assertEqual(self.lint(source).reason_code, E_POC_SYNTAX)


class ApiTest(unittest.TestCase):
    def test_unsupported_language(self):
        with self.assertRaises(ValueError):
            lint_poc("", "ruby")

    def test_string_instead_of_list(self):
        with self.assertRaises(TypeError):
            lint_poc(PY_OK, "python", target_modules="importer")

    def test_empty_source(self):
        for language in ("python", "javascript"):
            result = lint_poc("", language)
            self.assertEqual({v.rule for v in result.violations},
                             {"missing-payload", "missing-target"})


if __name__ == "__main__":
    unittest.main()
