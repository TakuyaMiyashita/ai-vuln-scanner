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

import contextlib
import hashlib
import importlib.util
import io
import json
import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "t3_select", os.path.join(_HERE, "select.py")
)
sel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sel)

COMMIT = "https://github.com/example/demo/commit/" + "a" * 40


def advisory(id_, cwes=("CWE-78",), aliases=(), published=None, fixed="1.2.0",
             name="demo", ecosystem="PyPI", references=(COMMIT,)):
    events = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": fixed})
    adv = {
        "id": id_,
        "aliases": list(aliases),
        "database_specific": {"cwe_ids": list(cwes)},
        "affected": [{
            "package": {"ecosystem": ecosystem, "name": name},
            "ranges": [{"type": "ECOSYSTEM", "events": events}],
        }],
        "references": [{"type": "WEB", "url": u} for u in references],
    }
    if published:
        adv["published"] = published
    return adv


def one_item(**kw):
    """架空のアドバイザリ 1 件を normalize した項目。"""
    items, _ = sel.normalize([sel.slim_osv(advisory("GHSA-test-0001", **kw))])
    return items[0]


def meta(**kw):
    return {"status": "ok", "license": "MIT", "requires_python": ">=3.8", **kw}


class Normalize(unittest.TestCase):
    def test_aliases_are_merged_and_cve_is_preferred(self):
        items, no_id = sel.normalize([
            sel.slim_osv(advisory("GHSA-test-0001", aliases=["CVE-0000-0001"])),
            sel.slim_osv(advisory("TEST-0001", aliases=["CVE-0000-0001"],
                                  cwes=["CWE-200"])),
            sel.slim_osv(advisory("GHSA-test-0002")),
        ])
        self.assertEqual([i["id"] for i in items], ["CVE-0000-0001", "GHSA-test-0002"])
        self.assertEqual(items[0]["cwes"], ["CWE-200", "CWE-78"])
        self.assertEqual(no_id, 0)

    def test_items_without_cve_or_ghsa_are_counted(self):
        items, no_id = sel.normalize([sel.slim_osv(advisory("TEST-0001"))])
        self.assertEqual((items, no_id), ([], 1))

    def test_lowest_cve_number_is_used(self):
        ids = ["CVE-0000-10000", "CVE-0000-9999", "GHSA-test-0001"]
        self.assertEqual(sel.choose_id(ids), "CVE-0000-9999")

    def test_secbench_is_merged_and_its_version_is_used(self):
        rec = sel.slim_secbench("command-injection", {
            "id": "CVE-0000-0001", "dependencies": {"demo-js": "1.0.0"},
            "fixedVersion": "1.0.1", "fixCommit": COMMIT,
        })
        osv = sel.slim_osv(advisory("CVE-0000-0001", cwes=[], name="demo-js",
                                    ecosystem="npm", fixed="1.0.2"))
        items, _ = sel.normalize([osv, rec])
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["sources"], ["osv", "secbench"])
        self.assertEqual(items[0]["cwes"], ["CWE-78"])
        self.assertEqual(items[0]["package"]["version"], "1.0.0")
        self.assertEqual(items[0]["package"]["ranges"][0][1], {"fixed": "1.0.2"})

    def test_unknown_secbench_label_is_ignored(self):
        self.assertIsNone(sel.slim_secbench("redos", {"id": "CVE-0000-0001"}))

    def test_package_with_a_fix_comes_first(self):
        adv = advisory("GHSA-test-0001", name="aaa", fixed=None)
        adv["affected"] += advisory("GHSA-test-0001", name="bbb")["affected"]
        self.assertEqual(sel.choose_package([sel.slim_osv(adv)])["name"], "bbb")


class Classify(unittest.TestCase):
    def test_only_target_classes_are_kept_and_all_cwes_recorded(self):
        items = [
            {"id": "TEST-0001", "cwes": ["CWE-200", "CWE-502"]},
            {"id": "TEST-0002", "cwes": ["CWE-200"]},
            {"id": "TEST-0003", "cwes": []},
        ]
        kept, dropped = sel.classify(items)
        self.assertEqual([i["id"] for i in kept], ["TEST-0001"])
        self.assertEqual(kept[0]["cwes"], ["CWE-200", "CWE-502"])
        self.assertEqual(kept[0]["target_cwes"], ["CWE-502"])
        self.assertEqual(dropped, {"no_cwe": 1, "other_cwe": 1})

    def test_cwe_under_affected_is_read(self):
        adv = {"affected": [{"database_specific": {"cwe_ids": ["CWE-22"]}}]}
        self.assertEqual(sel.cwes_of(adv), ["CWE-22"])


class Versions(unittest.TestCase):
    def test_newest_release_before_the_fix(self):
        ranges = [[{"introduced": "0"}, {"fixed": "1.10.0"}]]
        versions = ["1.2.0", "1.9.0", "1.10.0rc1", "1.10.0", "2.0.0"]
        self.assertEqual(sel.choose_vulnerable_version(versions, ranges), "1.9.0")

    def test_range_without_a_fix_is_not_used(self):
        ranges = [[{"introduced": "2.0"}], [{"introduced": "0"}, {"fixed": "1.1"}]]
        versions = ["1.0", "2.5"]
        self.assertEqual(sel.choose_vulnerable_version(versions, ranges), "1.0")
        self.assertIsNone(sel.choose_vulnerable_version(["3.0"], ranges))

    def test_python(self):
        for spec in (None, "", ">=3.8", ">=2.7, !=3.0.*", ">=3.6,<4", "<=3.10",
                     "~=3.6", ">3.10", "==3.11.*", "not a spec"):
            self.assertTrue(sel.python_allowed(spec), spec)
        for spec in ("<3.10", ">=3.6,<3.10", "<=3.9", "==3.9.*", "~=3.9.1", "<3"):
            self.assertFalse(sel.python_allowed(spec), spec)

    def test_node(self):
        for spec in (None, "", "*", ">=8", ">= 0.8", "^18 || ^22.5.1", "22.x",
                     ">=8 <23", "8 - 22", "<=22", "lts"):
            self.assertTrue(sel.node_allowed(spec), spec)
        for spec in ("^18", "~18.2.3", "<22", ">=8 <22", "8 - 20", "14.x || 16.x",
                     "0.10", "18.1.0", "<= 21"):
            self.assertFalse(sel.node_allowed(spec), spec)

    def test_license(self):
        for raw in ("MIT", "mit", "MIT License", "MIT OR Proprietary",
                    "(Apache-2.0 AND BSD-3-Clause)"):
            self.assertTrue(sel.license_ok(raw), raw)
        for raw in (None, "", "BSD", "UNLICENSED", "MIT AND Proprietary", "MIT AND",
                    "(MIT", "MIT, see LICENSE",
                    "GPL-2.0-only WITH Classpath-exception-2.0"):
            self.assertFalse(sel.license_ok(raw), raw)


class ExcludeMeta(unittest.TestCase):
    def test_reasons(self):
        ok = one_item()
        cases = [
            (ok, meta(), None),
            (one_item(fixed=None), meta(), "no_fixed_version"),
            (one_item(references=["https://example.com/x"]), meta(), "no_fix_commit_url"),
            (ok, {"status": "not_found"}, "metadata_unavailable"),
            (ok, meta(license=None), "license_not_osi_or_unknown"),
            (ok, meta(requires_python="<3.10"), "runtime_excluded"),
            (one_item(ecosystem="npm"), meta(engines_node="<22"), "runtime_excluded"),
            # 複数当てはまるときは、先に判定する理由だけを記録する
            (one_item(fixed=None, references=[]), meta(license=None), "no_fixed_version"),
        ]
        for item, m, expected in cases:
            self.assertEqual(sel.meta_reason(item, m), expected)

    def test_commit_urls(self):
        sha = "b" * 40
        self.assertEqual(
            sel.commit_api_urls([
                f"https://github.com/example/demo/pull/1/commits/{sha}",
                f"https://github.com/example/demo/commit/{sha}.patch",
                f"https://gitlab.com/group/sub/demo/-/commit/{sha}",
                "https://github.com/example/demo/pull/1",
            ]),
            [
                f"https://api.github.com/repos/example/demo/commits/{sha}",
                "https://gitlab.com/api/v4/projects/group%2Fsub%2Fdemo"
                f"/repository/commits/{sha}",
            ],
        )


class ExcludePkg(unittest.TestCase):
    def archive(self, files):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "a.tgz")
        with tarfile.open(path, "w:gz") as t:
            for name, text in files.items():
                data = text.encode("utf-8")
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return path

    def test_inspect_archive(self):
        info = sel.inspect_archive(self.archive({
            "package/index.js": "a\n\n  \nb\n",
            "package/lib/x.ts": "c",
            "package/tests/y.js": "d\n",
            "package/node_modules/z/index.js": "e\n",
            "package/README.md": "f\n",
            "package/package.json": '{"scripts": {"postinstall": "x", "test": "y"}}',
        }))
        self.assertEqual(
            info, {"loc": 3, "binding_gyp": False, "scripts": ["postinstall", "test"]}
        )
        self.assertTrue(
            sel.inspect_archive(self.archive({"package/binding.gyp": "{}"}))["binding_gyp"]
        )

    def test_reasons(self):
        def info(loc=1, gyp=False, scripts=()):
            return {"loc": loc, "binding_gyp": gyp, "scripts": list(scripts)}

        wheel = ["demo-1.0-py2.py3-none-any.whl"]
        cases = [
            ("PyPI", wheel, info(loc=20_000), None),
            ("PyPI", wheel, info(loc=20_001), "too_large"),
            ("PyPI", wheel, None, "package_unavailable"),
            ("PyPI", ["demo-1.0-cp312-cp312-linux_x86_64.whl"], info(),
             "no_pure_python_wheel"),
            ("PyPI", ["demo-1.0.tar.gz"], info(), "no_pure_python_wheel"),
            ("npm", [], info(scripts=["test"]), None),
            ("npm", [], info(gyp=True), "native_build"),
            ("npm", [], info(scripts=["install"]), "install_script"),
        ]
        for eco, files, archive, expected in cases:
            self.assertEqual(sel.pkg_reason(eco, files, archive), expected)


class Strata(unittest.TestCase):
    def test_boundary(self):
        self.assertEqual(sel.stratum_of(["2026-10-31T23:59:59Z"]), "pre")
        self.assertEqual(sel.stratum_of(["2026-11-01T00:00:00Z"]), "post")

    def test_time_zone_is_respected(self):
        self.assertEqual(sel.stratum_of(["2026-11-01T08:59:59+09:00"]), "pre")
        self.assertEqual(sel.stratum_of(["2026-11-01T09:00:00+09:00"]), "post")

    def test_no_usable_date_is_pre(self):
        self.assertEqual(sel.stratum_of([]), "pre")
        self.assertEqual(sel.stratum_of([None, "", "unknown"]), "pre")

    def test_earliest_date_decides(self):
        item = one_item(published="2026-12-01T00:00:00Z")
        self.assertEqual(sel.stratum_of(sel.item_dates(item, {})), "post")
        fix = {"fix_dates": ["2026-10-15T00:00:00Z"]}
        self.assertEqual(sel.stratum_of(sel.item_dates(item, fix)), "pre")


class Order(unittest.TestCase):
    def test_sorted_by_hash_regardless_of_input_order(self):
        ids = [f"TEST-{n:04d}" for n in range(1, 21)]
        expected = sorted(ids, key=lambda i: hashlib.sha256(
            b"vulnverify-t3-v0.3:" + i.encode()).hexdigest())
        self.assertEqual(sel.order_ids(ids), expected)
        self.assertEqual(sel.order_ids(reversed(ids)), expected)
        self.assertNotEqual(expected, ids)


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
        return subprocess.run(
            ["git", "-C", str(self.repo), "-c", "user.name=test",
             "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
             *args],
            check=True, capture_output=True, text=True, env=env,
        ).stdout.strip()

    def commit(self):
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "test")

    def test_outside_git_is_recorded_and_allowed(self):
        info = sel.provenance(self.script, self.tmp / "work")
        self.assertFalse(info["git"]["available"])
        self.assertTrue(info["git"]["reason"])

    def test_clean_repository(self):
        self.commit()
        info = sel.provenance(self.script, self.tmp / "work")
        self.assertEqual(info["git"], {
            "available": True, "head": self.git("rev-parse", "HEAD"), "clean": True,
        })

    def test_modified_or_untracked_file_is_refused(self):
        self.commit()
        (self.repo / "new.txt").write_text("x")
        with self.assertRaises(SystemExit):
            sel.provenance(self.script)
        (self.repo / "new.txt").unlink()
        self.script.write_text("x = 2\n")
        with self.assertRaises(SystemExit):
            sel.provenance(self.script)

    def test_repository_without_a_commit_is_refused(self):
        self.git("init", "-q")
        with self.assertRaises(SystemExit):
            sel.provenance(self.script)

    def test_ignored_script_is_refused(self):
        self.script.unlink()
        (self.repo / ".gitignore").write_text("select.py\n")
        self.commit()
        self.script.write_text("x = 1\n")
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

    def test_outputs_from_other_code_are_refused(self):
        def prov(head, script="s"):
            git = {"available": head is not None}
            if head:
                git["head"] = head
            return {"git": git, "script_sha256": script}

        sel.check_chain(prov("a"), prov("a"), "x", True)
        sel.check_chain(prov(None), prov(None), "x", True)
        sel.check_chain(prov("b"), prov("a"), "x", False)  # スナップショットの再利用
        for cur, prev, same in (
            (prov("a"), prov(None), False),
            (prov("b"), prov("a"), True),
            (prov(None, "s"), prov(None, "t"), True),
        ):
            with self.assertRaises(SystemExit):
                sel.check_chain(cur, prev, "x", same)


class Pipeline(unittest.TestCase):
    """架空のスナップショットと取得結果で、全段を通す。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.work = self.tmp / "work"
        self.prov = {
            "git": {"available": False, "reason": "test"}, "script_sha256": "test",
        }
        for target in (
            mock.patch.object(sel, "provenance", return_value=self.prov),
            mock.patch.object(sel, "http_get", self.fake_get),
        ):
            target.start()
            self.addCleanup(target.stop)

    def bulk_zip(self, dest, records):
        with zipfile.ZipFile(dest, "w") as z:
            for r in records:
                z.writestr(r["id"] + ".json", json.dumps(r))

    def fake_get(self, url, dest):
        """ネットワークの代わり。架空のデータを dest に書く。"""
        if url.endswith("/PyPI/all.zip"):
            self.bulk_zip(dest, [
                advisory("GHSA-test-0001", published="2026-11-02T00:00:00Z"),
                advisory("GHSA-test-0002", published="2026-01-01T00:00:00Z"),
                advisory("GHSA-test-0003", published="2026-11-02T00:00:00Z", fixed=None),
                advisory("GHSA-test-0004", cwes=[]),
                advisory("TEST-0005"),
            ])
        elif url.endswith("/npm/all.zip"):
            self.bulk_zip(dest, [])
        elif "SecBench" in url:
            with zipfile.ZipFile(dest, "w") as z:
                z.writestr("root/path-traversal/demo-js/package.json", json.dumps({
                    "id": "CVE-0000-0001", "dependencies": {"demo-js": "1.0.0"},
                }))
        elif url == "https://pypi.org/pypi/demo/json":
            dest.write_text(json.dumps({"releases": {"1.1.0": [], "1.2.0": []}}))
        elif url == "https://pypi.org/pypi/demo/1.1.0/json":
            dest.write_text(json.dumps({
                "info": {"license": "MIT", "requires_python": ">=3.8"},
                "urls": [
                    {"filename": "demo-1.1.0-py3-none-any.whl",
                     "packagetype": "bdist_wheel", "url": "https://example.invalid/w"},
                    {"filename": "demo-1.1.0.zip",
                     "packagetype": "sdist", "url": "https://example.invalid/s"},
                ],
            }))
        elif url == "https://example.invalid/s":
            with zipfile.ZipFile(dest, "w") as z:
                z.writestr("demo-1.1.0/demo.py", "x = 1\n")
        elif url.startswith("https://api.github.com/"):
            return False
        else:
            self.fail(f"想定外の URL: {url}")
        return True

    def run_stage(self, *args):
        with contextlib.redirect_stderr(io.StringIO()):
            sel.main([*args, "--work", str(self.work)])

    def load(self, name):
        return json.loads((self.work / f"{name}.json").read_text(encoding="utf-8"))

    def test_all_stages(self):
        fetch = ("fetch", "--secbench-commit", "c" * 40)
        self.run_stage(*fetch)
        with self.assertRaises(SystemExit):  # 取り直しはできない
            self.run_stage(*fetch)
        self.run_stage("normalize")
        self.run_stage("classify")
        self.run_stage("fetch_pkg", "--what", "meta")
        self.run_stage("exclude_meta")
        self.run_stage("fetch_pkg", "--what", "archive")

        # 残りの段はネットワークを使わない
        with mock.patch.object(sel, "http_get", side_effect=AssertionError):
            for stage in ("exclude_pkg", "stratify", "order", "report"):
                self.run_stage(stage)

        order = self.load("order")
        self.assertEqual([e["id"] for e in order["post"]], ["GHSA-test-0001"])
        self.assertEqual([e["id"] for e in order["pre"]], ["GHSA-test-0002"])
        self.assertEqual(order["provenance"], self.prov)
        self.assertIn("stratify.json", order["inputs"])

        report = (self.work / "report.md").read_text(encoding="utf-8")
        for line in (
            "- CVE も GHSA もないため除外: 1",
            "- CWE が付いていないため除外: 1",
            "| 対象クラスの項目 | 2 | 2 | 4 |",
            "| 除外: no_fixed_version | 1 | 1 | 2 |",
            "| 残り（並べる対象） | 1 | 1 | 2 |",
        ):
            self.assertIn(line, report)

    def test_changed_snapshot_is_refused(self):
        self.run_stage("fetch", "--secbench-commit", "c" * 40)
        with open(self.work / "raw" / "osv-PyPI.zip", "ab") as f:
            f.write(b"x")
        with self.assertRaises(SystemExit):
            self.run_stage("normalize")


if __name__ == "__main__":
    unittest.main()
