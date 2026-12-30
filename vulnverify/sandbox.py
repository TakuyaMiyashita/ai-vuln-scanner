"""bubblewrap による隔離実行。対象コードも PoC も信頼しない。

守るもの: ホームのファイル(認証情報、鍵)、ネットワーク、資源。隔離が用意できない
環境では何も実行しない(fail closed)。弱い隔離は実装しない。L2 未満では実行しない
ので、--allow-weak-isolation があっても結果は変わらない。

bwrap の引数は開発環境で動作を確認した形に合わせてある。ホストの /proc は見せない
(PID 名前空間の外のプロセスの引数や環境変数が読めてしまう)。このため /proc を要る
ランタイムや PoC は失敗し、判定側が E_SANDBOX_NO_PROC に倒す。
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

LEVEL = "L2"
RUNTIME_DIR = Path(__file__).parent / "runtime"
PROBE_TIMEOUT = 30.0

# 1回の実行から読み戻す標準出力・標準エラーの上限。PoC が大量に出力しても
# メモリを食わないよう、いったんファイルに落としてから先頭と末尾だけ読む
MAX_OUTPUT_BYTES = 200_000
_HEAD_BYTES = 120_000

# prlimit で掛ける資源制限。RLIMIT_AS は Node の仮想メモリで誤爆するので付けない
CPU_SECONDS = 60
MAX_FILE_BYTES = 32_000_000
MAX_OPEN_FILES = 256
MAX_PROCESSES = 256

_PATH = "/usr/bin:/bin"
# 隔離の中に見せる偽の利用者情報。本物の /etc/passwd にはホームのパスと利用者名が入る
_FAKE_PASSWD = "vulnverify:x:1000:1000:vulnverify:/tmp:/bin/sh\n"
_FAKE_GROUP = "vulnverify:x:1000:\n"
_FAKE_HOSTS = "127.0.0.1 localhost\n::1 localhost\n"

_DOCKER_REASON = ("{name} による隔離は未実装。bubblewrap を使う場合は --isolation bwrap、"
                  "または --isolation auto を指定する")


@dataclass(frozen=True)
class Isolation:
    """使える隔離。bwrap は絶対パス。"""
    level: str
    bwrap: str
    prlimit: str | None
    node: str | None            # 隔離の中で動く node。無ければ JS アダプタを使わない
    probes: dict = field(default_factory=dict)


@dataclass
class RunResult:
    exit: int | None            # シグナルで終わった場合は None
    signal: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.exit == 0 and not self.timed_out

    @property
    def crashed(self) -> bool:
        """資源の枯渇やシグナルでの終了。判定では E_RESOURCE に倒す。"""
        return self.timed_out or self.signal is not None


def _which_abs(name: str) -> str | None:
    """PATH に . があるときに、カレントディレクトリの偽物を拾わないようにする。"""
    path = shutil.which(name)
    return path if path and os.path.isabs(path) else None


def _mount_args(path: str) -> list[str]:
    """/bin などを、ホストでの実体の形(シンボリックリンクか実ディレクトリか)に合わせる。"""
    if os.path.islink(path):
        return ["--symlink", os.readlink(path), path]
    if os.path.isdir(path):
        return ["--ro-bind", path, path]
    return []


def _etc_files(tmp: Path) -> list[str]:
    tmp.mkdir(parents=True, exist_ok=True)
    args = []
    for name, text in (("passwd", _FAKE_PASSWD), ("group", _FAKE_GROUP), ("hosts", _FAKE_HOSTS)):
        path = tmp / name
        path.write_text(text, encoding="utf-8")
        args += ["--ro-bind", str(path), f"/etc/{name}"]
    if os.path.isdir("/etc/ssl"):
        args += ["--ro-bind", "/etc/ssl", "/etc/ssl"]
    return args


def bwrap_args(bwrap: str, work_host: Path, etc_dir: Path,
               env_extra: dict[str, str] | None = None,
               binds: dict[str, Path] | None = None) -> list[str]:
    """隔離の形を組み立てる。ここだけを見れば、何が見えて何が見えないかが分かる。"""
    env = {
        "PATH": _PATH,
        "HOME": "/tmp",                 # ホストのホームは見せない
        "LANG": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONDONTWRITEBYTECODE": "1",
        "NODE_OPTIONS": "",
        **(env_extra or {}),
    }
    args = [
        bwrap,
        "--unshare-all",                # net/pid/ipc/uts/user/cgroup。外向きの通信は届かない
        "--die-with-parent",
        "--new-session",                # 端末を乗っ取る TIOCSTI を使わせない
        "--cap-drop", "ALL",
        "--ro-bind", "/usr", "/usr",
    ]
    for path in ("/bin", "/sbin", "/lib", "/lib32", "/lib64"):
        args += _mount_args(path)
    args += _etc_files(etc_dir)
    args += [
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--dir", "/work",
        "--bind", str(work_host), "/work",
    ]
    for guest, host in (binds or {}).items():
        args += ["--bind", str(host), guest]
    args += ["--chdir", "/work", "--clearenv"]
    for key, value in env.items():
        args += ["--setenv", key, value]
    return args


def _limits(prlimit: str | None) -> list[str]:
    if prlimit is None:
        return []
    return [prlimit, f"--cpu={CPU_SECONDS}", f"--fsize={MAX_FILE_BYTES}",
            f"--nofile={MAX_OPEN_FILES}", "--core=0", f"--nproc={MAX_PROCESSES}"]


def _read(path: Path) -> tuple[str, bool]:
    """上限を超える出力は、先頭と末尾だけを残す。"""
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            if size <= MAX_OUTPUT_BYTES:
                raw, cut = f.read(), False
            else:
                head = f.read(_HEAD_BYTES)
                f.seek(size - (MAX_OUTPUT_BYTES - _HEAD_BYTES))
                raw = head + "\n...(途中を省略)...\n".encode() + f.read()
                cut = True
    except OSError:
        return "", False
    return raw.decode("utf-8", "replace"), cut


def run(isolation: Isolation, work_host: Path, argv: list[str], *, timeout: float,
        env_extra: dict[str, str] | None = None,
        binds: dict[str, Path] | None = None) -> RunResult:
    """work_host を /work として見せ、その中で argv を実行する。

    binds は、/work のほかに書き込み可能で見せるもの(隔離の中のパス → ホスト側)。
    """
    with tempfile.TemporaryDirectory(prefix="vulnverify-sb-") as tmp:
        out_path, err_path = Path(tmp) / "out", Path(tmp) / "err"
        args = _limits(isolation.prlimit) + bwrap_args(
            isolation.bwrap, work_host, Path(tmp) / "etc", env_extra, binds) + list(argv)
        t0 = time.monotonic()
        with open(out_path, "wb") as out, open(err_path, "wb") as err:
            # 新しいセッションで起動し、タイムアウト時にプロセスグループごと止める
            p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                 cwd=tmp, env={"PATH": _PATH}, start_new_session=True)
            timed_out = False
            try:
                code = p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_group(p)
                code = p.wait()
        duration = time.monotonic() - t0
        stdout, cut_out = _read(out_path)
        stderr, cut_err = _read(err_path)
    # bwrap は、中のプロセスがシグナルで死ぬと 128+番号 を終了コードにして返す。
    # 本当に 128 以上で終わるプログラムと区別はつかないが、判定不能側に倒すので安全
    killed = -code if code < 0 else (code - 128 if code > 128 else None)
    return RunResult(
        exit=None if killed is not None else code,
        signal=killed,
        stdout=stdout, stderr=stderr, timed_out=timed_out,
        duration_s=round(duration, 3), truncated=cut_out or cut_err)


def _kill_group(p: subprocess.Popen) -> None:
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        p.kill()


def _probe_once(isolation: Isolation, home: str) -> dict:
    """隔離が本当に効いているかを、隔離の中から確かめる。"""
    with tempfile.TemporaryDirectory(prefix="vulnverify-probe-") as work:
        shutil.copy(RUNTIME_DIR / "probe.py", Path(work) / "probe.py")
        r = run(isolation, Path(work), ["python3", "-I", "probe.py", home],
                timeout=PROBE_TIMEOUT)
    if not r.ok:
        return {"error": f"プローブが終了コード {r.exit}(signal {r.signal})で終わった",
                "stderr": r.stderr[-500:]}
    try:
        return json.loads(r.stdout.strip().split("\n")[-1])
    except (ValueError, IndexError):
        return {"error": "プローブの出力を読み取れない", "stderr": r.stderr[-500:]}


def _probe_node(isolation: Isolation) -> bool:
    with tempfile.TemporaryDirectory(prefix="vulnverify-probe-") as work:
        r = run(isolation, Path(work), ["node", "-e", "process.stdout.write('ok')"],
                timeout=PROBE_TIMEOUT)
    return r.ok and r.stdout.strip() == "ok"


# プローブが満たすべき条件。1つでも欠けたら隔離なしとして扱う
REQUIRED_PROBES = {
    "network_blocked": "隔離の中から外部へ接続できてしまう",
    "home_hidden": "隔離の中からホームディレクトリが見える",
    "ssh_hidden": "隔離の中から ~/.ssh が見える",
    "proc_hidden": "ホストの /proc が見えている",
    "tmp_writable": "/tmp に書けない",
    "work_writable": "/work に書けない",
    "loopback_ok": "隔離の中の loopback が使えない(SSRF のオラクルに要る)",
}


def probe(isolation: str, *, home: str | None = None) -> tuple[Isolation | None, str]:
    """使える隔離と、使えない場合の理由を返す。

    docker / podman は未実装なので、黙って bwrap に落とさず使えない理由を返す。
    """
    if isolation in ("docker", "podman"):
        return None, _DOCKER_REASON.format(name=isolation)
    if isolation not in ("auto", "bwrap"):
        return None, f"未知の隔離の指定: {isolation}"

    bwrap = _which_abs("bwrap")
    if bwrap is None:
        return None, ("bubblewrap(bwrap)が見つからない。検証は隔離の中でしか行わないので、"
                      "bubblewrap を入れるか --no-verify を付ける")
    candidate = Isolation(LEVEL, bwrap, _which_abs("prlimit"), None)
    probes = _probe_once(candidate, home if home is not None else os.path.expanduser("~"))
    if "error" in probes:
        return None, f"隔離の自己診断に失敗した: {probes['error']}"
    missing = [text for key, text in REQUIRED_PROBES.items() if probes.get(key) is not True]
    if missing:
        return None, "隔離が想定どおりに効いていない: " + "、".join(missing)

    node = _which_abs("node")
    node_ok = node is not None and _probe_node(candidate)
    return Isolation(LEVEL, bwrap, candidate.prlimit, node if node_ok else None,
                     {**probes, "node": node_ok}), ""


def copy_runtime(dest: Path, names: list[str]) -> None:
    """ハーネスとランナーを作業ディレクトリへ置く。"""
    dest.mkdir(parents=True, exist_ok=True)
    for name in names:
        shutil.copy(RUNTIME_DIR / name, dest / name)
