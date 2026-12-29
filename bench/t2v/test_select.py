"""select.py のテスト。架空の ID だけを使い、ネットワークには触れない。

実行: python3 test_select.py
"""
import os
import sys

# select.py が標準ライブラリの select を隠さないように、先に検索パスから外す
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.getcwd()) != _HERE]
# __pycache__ が残ると作業ツリーが汚れ、select.py が実行を拒否する
sys.dont_write_bytecode = True

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "t2v_select", os.path.join(_HERE, "select.py")
)
sel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sel)

ROUTE = "def init(app):\n    @app.route('/x')\n    def view():\n        return ''\n"


def cases(cwe, positive, count, start=0):
    return [
        {"id": f"TEST-{cwe}-{'P' if positive else 'N'}-{n:04d}",
         "cwe": cwe, "positive": positive}
        for n in range(start, start + count)
    ]


def key(case_id):
    return hashlib.sha256(b"vulnverify-t2v-v0.3:" + case_id.encode()).hexdigest()


class Normalize(unittest.TestCase):
    def test_expected_results(self):
        text = (
            "# test name, category, real vulnerability, cwe\n"
            "TEST-0001,cmdi,true,78\n"
            "TEST-0002,sqli,false,89\n"
            "TEST-0003,hash,true,328\n"
        )
        self.assertEqual(sel.parse_expected(text), [
            {"id": "TEST-0001", "cwe": 78, "positive": True},
            {"id": "TEST-0002", "cwe": 89, "positive": False},
        ])

    def test_entry_kind(self):
        self.assertEqual(sel.entry_kind(ast.parse(ROUTE)), "wsgi_request")
        self.assertIsNone(sel.entry_kind(ast.parse("def main():\n    pass\n")))

    def test_dependencies_are_followed_through_local_modules(self):
        sources = {
            "testcode/a.py": "import os\nfrom flask import request\n",
            "testcode/b.py": "import helpers.db\n",
            "testcode/c.py": "from helpers import db\n",
            "testcode/d.py": "def f():\n    import otherlib.x\n",
            "helpers/__init__.py": "",
            "helpers/db.py": "from . import low\n",
            "helpers/low.py": "import thirdparty\nimport helpers.db\n",
        }
        expected = {"a": [], "b": ["thirdparty"], "c": ["thirdparty"], "d": ["otherlib"]}
        for name, extra in expected.items():
            self.assertEqual(sel.extra_modules(f"testcode/{name}.py", sources), extra)


class Exclude(unittest.TestCase):
    def test_reasons(self):
        def reason(kind, extra=()):
            return sel.exclude_reason({"entry_kind": kind, "extra_modules": list(extra)})

        self.assertIsNone(reason("wsgi_request"))
        self.assertIsNone(reason("function_call"))
        self.assertEqual(reason(None), "entry_kind")
        self.assertEqual(reason("wsgi_request", ["thirdparty"]), "extra_dependency")


class Choose(unittest.TestCase):
    def test_allocation(self):
        self.assertEqual(sel.allocate([22, 78, 89, 94, 502], 25),
                         {22: 5, 78: 5, 89: 5, 94: 5, 502: 5})
        # 余りは、CWE 番号の数としての昇順（文字列の順ではない）
        self.assertEqual(sel.allocate([502, 89, 22], 25), {22: 9, 89: 8, 502: 8})

    def test_first_in_hash_order_is_taken_for_each_class(self):
        pool = cases(22, True, 40) + cases(78, True, 40) + cases(22, False, 40)
        got = sel.choose(pool, [22, 78], True)
        for cwe, n in ((22, 13), (78, 12)):
            ids = sorted((c["id"] for c in cases(cwe, True, 40)), key=key)
            self.assertEqual([c["id"] for c in got["allocated"] if c["cwe"] == cwe],
                             ids[:n])
        self.assertEqual((got["supplemented"], got["shortage"]), ([], 0))
        self.assertEqual(got, sel.choose(pool[::-1], [22, 78], True))

    def test_shortage_is_supplemented_across_classes(self):
        pool = cases(22, True, 3) + cases(78, True, 30) + cases(89, True, 30)
        got = sel.choose(pool, [22, 78, 89], True)
        self.assertEqual(len(got["allocated"]), 3 + 8 + 8)
        taken = {c["id"] for c in got["allocated"]}
        rest = sorted((c["id"] for c in pool if c["id"] not in taken), key=key)
        self.assertEqual([c["id"] for c in got["supplemented"]], rest[:6])
        self.assertEqual(got["shortage"], 0)

    def test_class_emptied_by_exclusion_keeps_its_quota(self):
        got = sel.choose(cases(22, True, 40), [22, 502], True)
        self.assertEqual(got["quota"], {22: 13, 502: 12})
        self.assertEqual((len(got["allocated"]), len(got["supplemented"])), (13, 12))

    def test_remaining_shortage_is_reported(self):
        got = sel.choose(cases(22, True, 10), [22], True)
        self.assertEqual((len(got["allocated"]), got["shortage"]), (10, 15))


class Provenance(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.script = self.repo / "select.py"
        self.script.write_text("x = 1\n")
        (self.repo / "SELECTION.md").write_text("rules\n")

    def git(self, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(
            ["git", "-C", str(self.repo), "-c", "user.name=test",
             "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
             *args],
            check=True, capture_output=True, env=env,
        )

    def commit(self):
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "test")

    def test_outside_git_is_recorded_and_allowed(self):
        info = sel.provenance(self.script, self.tmp / "work")
        self.assertFalse(info["git"]["available"])

    def test_clean_repository_is_allowed_and_dirty_one_is_refused(self):
        self.commit()
        info = sel.provenance(self.script, self.tmp / "work")
        self.assertTrue(info["git"]["available"] and info["git"]["clean"])
        self.script.write_text("x = 2\n")
        with self.assertRaises(SystemExit):
            sel.provenance(self.script)

    def test_git_failure_inside_a_repository_is_refused(self):
        self.commit()
        with mock.patch.object(sel.subprocess, "run", side_effect=OSError("no git")):
            with self.assertRaises(SystemExit):
                sel.provenance(self.script)

    def test_work_directory_inside_the_repository_is_refused(self):
        self.commit()
        with self.assertRaises(SystemExit):
            sel.provenance(self.script, self.repo / "work")


class Pipeline(unittest.TestCase):
    def test_all_stages(self):
        tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, tmp)
        prov = {"git": {"available": False, "reason": "test"}, "script_sha256": "test"}

        def fake_get(url, dest):
            rows, files = ["# test name, category, real vulnerability, cwe"], {}
            pool = cases(22, True, 30) + cases(22, False, 30)
            for n, c in enumerate(pool):
                rows.append(f"{c['id']},x,{str(c['positive']).lower()},{c['cwe']}")
                files[c["id"]] = ROUTE if n else "import thirdparty\n" + ROUTE
            with zipfile.ZipFile(dest, "w") as z:
                z.writestr("root/expectedresults-0.1.csv", "\n".join(rows))
                for name, source in files.items():
                    z.writestr(f"root/testcode/{name}.py", source)

        def run(*args):
            with contextlib.redirect_stderr(io.StringIO()):
                sel.main([*args, "--work", str(tmp / "work")])

        with mock.patch.object(sel, "provenance", return_value=prov):
            with mock.patch.object(sel, "http_get", fake_get):
                run("fetch", "--commit", "c" * 40)
                with self.assertRaises(SystemExit):  # 取り直しはできない
                    run("fetch", "--commit", "c" * 40)
            with mock.patch.object(sel, "http_get", side_effect=AssertionError):
                for stage in ("normalize", "exclude", "choose"):
                    run(stage)

        def load(name):
            return json.loads((tmp / "work" / f"{name}.json").read_text(encoding="utf-8"))

        self.assertEqual(load("exclude")["counts"],
                         {"input": 60, "kept": 59, "excluded": {"extra_dependency": 1}})
        got = load("choose")
        self.assertEqual(got["provenance"], prov)
        for label in ("positive", "negative"):
            self.assertEqual(len(got[label]["allocated"]), 25)


if __name__ == "__main__":
    unittest.main()
