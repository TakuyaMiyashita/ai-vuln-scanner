"""隔離のテスト。本物の bwrap がない環境ではスキップする。"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vulnverify import sandbox

HAS_BWRAP = sandbox._which_abs("bwrap") is not None


class ProbeTest(unittest.TestCase):
    def test_docker_is_not_silently_downgraded(self):
        for name in ("docker", "podman"):
            iso, reason = sandbox.probe(name)
            self.assertIsNone(iso)
            self.assertIn("未実装", reason)
            self.assertIn(name, reason)

    def test_unknown_isolation(self):
        self.assertIsNone(sandbox.probe("none")[0])

    def test_missing_bwrap(self):
        with mock.patch.object(sandbox, "_which_abs", return_value=None):
            iso, reason = sandbox.probe("auto")
        self.assertIsNone(iso)
        self.assertIn("bubblewrap", reason)


@unittest.skipUnless(HAS_BWRAP, "bwrap がない")
class RealIsolationTest(unittest.TestCase):
    def setUp(self):
        self.isolation, reason = sandbox.probe("bwrap")
        self.assertIsNotNone(self.isolation, reason)

    def run_in(self, argv, timeout=30.0, **kw):
        with tempfile.TemporaryDirectory() as work:
            self.work = Path(work)
            return sandbox.run(self.isolation, self.work, argv, timeout=timeout, **kw)

    def test_probe_items(self):
        for key in sandbox.REQUIRED_PROBES:
            self.assertIs(self.isolation.probes[key], True, key)

    def test_network_and_home_are_not_reachable(self):
        script = (
            "import json,os,socket\n"
            "s=socket.socket(); s.settimeout(3)\n"
            "try:\n"
            "    s.connect(('1.1.1.1', 53)); net='connected'\n"
            "except OSError as e:\n"
            "    net=e.errno\n"
            "print(json.dumps({'net': net, 'root': sorted(os.listdir('/')),\n"
            "                  'home': os.environ['HOME'], 'etc': sorted(os.listdir('/etc'))}))\n")
        r = self.run_in(["python3", "-I", "-c", script])
        self.assertTrue(r.ok, r.stderr)
        got = json.loads(r.stdout)
        self.assertNotEqual(got["net"], "connected")
        self.assertEqual(got["home"], "/tmp")
        self.assertNotIn("home", got["root"])
        self.assertNotIn("proc", got["root"])
        self.assertIn("passwd", got["etc"])

    def test_passwd_does_not_leak_the_real_user(self):
        r = self.run_in(["python3", "-I", "-c",
                         "print(open('/etc/passwd').read()); print(open('/etc/hosts').read())"])
        self.assertIn("vulnverify", r.stdout)
        self.assertIn("127.0.0.1 localhost", r.stdout)
        self.assertNotIn(str(Path.home()), r.stdout)

    def test_work_is_shared_both_ways(self):
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / "in.txt").write_text("hello", encoding="utf-8")
            r = sandbox.run(self.isolation, Path(work), [
                "python3", "-I", "-c",
                "open('out.txt','w').write(open('in.txt').read().upper())"], timeout=30)
            self.assertTrue(r.ok, r.stderr)
            self.assertEqual((Path(work) / "out.txt").read_text("utf-8"), "HELLO")

    def test_env_extra_is_passed(self):
        r = self.run_in(["python3", "-I", "-c", "import os; print(os.environ['CANARY_DIR'])"],
                        env_extra={"CANARY_DIR": "/work/canary"})
        self.assertEqual(r.stdout.strip(), "/work/canary")

    def test_timeout_kills_the_process_group(self):
        r = self.run_in(["python3", "-I", "-c",
                         "import subprocess,time\n"
                         "subprocess.Popen(['sleep','300'])\ntime.sleep(300)\n"], timeout=3.0)
        self.assertTrue(r.timed_out)
        self.assertTrue(r.crashed)
        self.assertLess(r.duration_s, 30)

    def test_large_output_is_truncated(self):
        r = self.run_in(["python3", "-I", "-c",
                         "import sys\nfor _ in range(20000): sys.stdout.write('x'*100+'\\n')"])
        self.assertTrue(r.truncated)
        self.assertLessEqual(len(r.stdout.encode()), sandbox.MAX_OUTPUT_BYTES + 100)

    def test_signal_exit_is_reported(self):
        r = self.run_in(["python3", "-I", "-c", "import os,signal; os.kill(os.getpid(), 9)"])
        self.assertIsNone(r.exit)
        self.assertTrue(r.crashed)

    def test_node_runs_if_present(self):
        if self.isolation.node is None:
            self.skipTest("隔離の中で node が動かない")
        r = self.run_in(["node", "-e", "console.log(process.version)"])
        self.assertTrue(r.ok, r.stderr)
        self.assertTrue(r.stdout.startswith("v"))


if __name__ == "__main__":
    unittest.main()
