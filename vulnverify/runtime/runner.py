"""隔離の中で最初に動く信頼側のコード(Python)。

順序が要点:
1. 設定を読んでハーネスを初期化し、設定ファイルを消す(PoC に成功条件を見せない)
2. SSRF の待ち受けを立てる(ペイロードの宛先が決まる)
3. シンクのフックを PoC より先に掛ける
4. PoC を実行する(異常終了しても result は残す)

起動: python3 -I -X faulthandler runner.py <設定ファイル>
-I はカレントディレクトリとユーザの site-packages を読まない。対象とハーネスの
置き場所だけを、ここで明示的に sys.path に足す。
"""
import json
import os
import sys
import threading
import time
import traceback

WORK = "/work"
LISTENER_GRACE = 0.4        # PoC 終了後、遅れて届く要求を待つ猶予

# codeinj のフックは builtins.compile / exec を差し替える。ランナー自身が PoC を
# 読み込むのに使う分までフックを通さないよう、本物を先に取っておく
_compile, _exec = compile, exec


def _load(path):
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    # PoC が読めないように、実行の前に消す
    os.unlink(path)
    return cfg


class _Listener:
    """loopback の待ち受け。攻撃用のパスと良性用のパスを分けて数える。"""

    def __init__(self, nonce):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.hits = {"attack": 0, "benign": 0, "other": 0}
        self.paths = []
        attack_path = "/vv/" + nonce
        hits, paths = self.hits, self.paths

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def _record(self):
                if self.path == attack_path:
                    hits["attack"] += 1
                elif self.path.startswith("/vv/benign"):
                    hits["benign"] += 1
                else:
                    hits["other"] += 1
                if len(paths) < 50:
                    paths.append(self.path)
                body = b"vulnverify\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_HEAD = do_PUT = _record

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        time.sleep(LISTENER_GRACE)
        self.server.shutdown()
        self.server.server_close()


def _prepare_paths(cfg):
    sys.path.insert(0, cfg["target_root"])
    sys.path.insert(0, WORK)


def main(argv):
    cfg = _load(argv[1])
    _prepare_paths(cfg)
    import harness

    listener = None
    if cfg["kind"] == "ssrf":
        listener = _Listener("".join(cfg["nonce_parts"]))
        cfg["ssrf_port"] = listener.port
    harness._init(cfg)
    hooks = harness._install_hooks()

    error = None
    try:
        if cfg["run_kind"] == "S":
            harness._self_test()
        else:
            _run_poc(cfg["poc_path"])
    except BaseException as e:
        error = {"type": type(e).__name__, "message": str(e)}
        traceback.print_exc()
    finally:
        if listener is not None:
            listener.close()
        harness._write_result(cfg["result_path"], {
            "error": error,
            "hooks": hooks,
            "listener": None if listener is None else
            {"port": listener.port, "hits": listener.hits, "paths": listener.paths},
        })
    return 1 if error else 0


def _run_poc(path):
    with open(path, encoding="utf-8") as f:
        source = f.read()
    # import ではなく実行する。PoC からは harness が初期化済みのまま見える
    code = _compile(source, path, "exec")
    _exec(code, {"__name__": "__main__", "__file__": path, "__builtins__": __builtins__})


sys.exit(main(sys.argv))
