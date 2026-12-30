"""隔離の自己診断。隔離の中で最初に動き、効いているかを実際に試して JSON を1行出す。

「設定したつもり」で済ませないため、どの項目も実際の操作で確かめる。確かめられな
かった項目は false にして、呼び出し側が隔離なしとして扱えるようにする(fail closed)。
"""
import errno
import json
import os
import socket
import sys
import threading

# 経路がなければ即座に失敗する宛先。時間切れは「遮断を確認できなかった」として扱う
_OUTSIDE = ("1.1.1.1", 53)
_UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EPERM,
                errno.EACCES, errno.EAFNOSUPPORT}


def _network_blocked():
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(_OUTSIDE)
    except OSError as e:
        return e.errno in _UNREACHABLE
    else:
        return False
    finally:
        s.close()


def _writable(path):
    try:
        probe = os.path.join(path, ".vv-write-probe")
        with open(probe, "w") as f:
            f.write("x")
        os.unlink(probe)
    except OSError:
        return False
    return True


def _loopback_ok():
    """SSRF のオラクルは隔離の中の loopback に依るので、使えることを確かめる。"""
    server = socket.socket()
    try:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        got = []

        def accept():
            try:
                conn, _ = server.accept()
                got.append(conn.recv(16))
                conn.close()
            except OSError:
                pass

        thread = threading.Thread(target=accept)
        thread.start()
        client = socket.socket()
        client.settimeout(3)
        client.connect(server.getsockname())
        client.sendall(b"ping")
        client.close()
        thread.join(3)
    except OSError:
        return False
    finally:
        server.close()
    return got == [b"ping"]


def main():
    home = sys.argv[1] if len(sys.argv) > 1 else ""
    print(json.dumps({
        "network_blocked": _network_blocked(),
        # ホームと ~/.ssh は、ホスト側のパスを直接見に行って存在しないことを確かめる
        "home_hidden": bool(home) and not os.path.exists(home),
        "ssh_hidden": bool(home) and not os.path.exists(os.path.join(home, ".ssh")),
        "proc_hidden": not os.path.exists("/proc/1/cmdline"),
        "tmp_writable": _writable("/tmp"),
        "work_writable": _writable("/work"),
        "loopback_ok": _loopback_ok(),
        "python_version": "%d.%d.%d" % sys.version_info[:3],
    }))


main()
