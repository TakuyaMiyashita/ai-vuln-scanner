"""隔離の中で PoC が使うハーネス(Python)。PoC からは `import harness` で使う。

公開するのは target / payload / benign / invoke / fixture の5つだけ。攻撃入力は
ここが作って返し、PoC には組み立てさせない。成功の証拠(ノンス・秘密値)は PoC に
渡さないので、PoC からは「どうなれば成功か」が分からない。

ここは隔離の中の信頼側のコードで、PoC より先に runner が初期化する。PoC からは
_ で始まる名前に触れないことを Lint で確かめている(回避できる前提に立ち、
Run N のシンク無害化と併用して安全側を保つ)。
"""
import io
import json
import os
import sys
import traceback

# 本物を残しておく。フックを掛けた後も、ハーネス自身と無害化の実装はこれを使う
_real_open = open
_real_os_open = os.open

_MAX_REPR = 400
_MAX_RECORDS = 200

_state = None


class _Record:
    """観測の記録。result.json にそのまま入る。"""

    def __init__(self):
        self.invokes = []
        self.sink_calls = []
        self.payload_used = False
        self.target_loaded = None
        self.target_error = None

    def invoke(self, name, args, result=None, error=None):
        if len(self.invokes) < _MAX_RECORDS:
            self.invokes.append({"fn": name, "args": args, "result": result, "error": error})

    def sink(self, name, traced, blocked, detail=""):
        # 通常動作(import 時のファイル読みなど)の記録で埋まらないよう、入力の
        # 痕跡がある呼び出しだけを残す。痕跡の意味は実行種別で変わる(_trace_in)
        if traced and len(self.sink_calls) < _MAX_RECORDS:
            self.sink_calls.append({"sink": name, "input_in_args": True,
                                    "blocked": blocked, "detail": detail[:200]})


class _State:
    def __init__(self, cfg):
        self.cfg = cfg
        self.kind = cfg["kind"]
        self.run_kind = cfg["run_kind"]
        self.parts = tuple(cfg["nonce_parts"])
        self.joined = "".join(self.parts)
        self.secret = cfg.get("secret")
        self.canary_dir = cfg["canary_dir"]
        self.fixture_dir = cfg["fixture_dir"]
        self.secret_file = cfg.get("secret_file")
        self.port = cfg.get("ssrf_port") or 0
        self.record = _Record()
        self.fixture = None
        self.db_secret_blocked = 0


def _init(cfg):
    """runner だけが呼ぶ。"""
    global _state
    _state = _State(cfg)
    return _state


def _short(value):
    try:
        text = repr(value)
    except Exception as e:          # repr が壊れている対象でも記録は残す
        text = "<repr 不能: %s>" % type(e).__name__
    return text[:_MAX_REPR] + ("...(省略)" if len(text) > _MAX_REPR else "")


# --- 公開 API ---

def target(entry):
    """対象を読み込んで返す。"module" か "module:symbol"。"""
    module_name, _, symbol = str(entry).partition(":")
    try:
        module = __import__(module_name, fromlist=["*"] if "." in module_name else [])
        for part in module_name.split(".")[1:]:
            module = getattr(module, part)
        value = getattr(module, symbol) if symbol else module
    except BaseException as e:
        _state.record.target_loaded = False
        _state.record.target_error = "%s: %s" % (type(e).__name__, e)
        raise
    _state.record.target_loaded = True
    return value


def payload():
    """ハーネスが作った攻撃入力。良性対照(Run C)では benign の値を返す。

    同じ PoC をそのまま対照に使えるようにするため。PoC が「攻撃のときだけ別の
    呼び方をする」ことができなくなる。
    """
    _state.record.payload_used = True
    if _state.run_kind == "C":
        return benign()
    return _attack_value()


def benign():
    """良性入力。"""
    if _state.kind == "deser":
        import pickle
        return pickle.dumps({"user": "alice", "role": "viewer"})
    return _fill_port(_state.cfg["benign"])


def invoke(fn, *args, **kwargs):
    """呼び出しを記録しつつ実行する。コルーチンは await した結果を記録する。"""
    name = getattr(fn, "__qualname__", None) or getattr(fn, "__name__", None) or _short(fn)
    shown = ", ".join([_short(a) for a in args]
                      + ["%s=%s" % (k, _short(v)) for k, v in kwargs.items()])
    try:
        result = fn(*args, **kwargs)
        if _is_awaitable(result):
            import asyncio
            result = asyncio.run(_await(result))
    except BaseException as e:
        _state.record.invoke(name, shown, error="%s: %s" % (type(e).__name__, e))
        raise
    _state.record.invoke(name, shown, result=_short(result))
    return result


def fixture():
    """クラス別の初期状態。対象に渡すのはこれだけで、秘密値そのものは渡さない。"""
    if _state.fixture is None:
        _state.fixture = _build_fixture()
    return _state.fixture


# --- 内部 ---

def _is_awaitable(value):
    return hasattr(value, "__await__") or (
        hasattr(value, "send") and hasattr(value, "throw") and hasattr(value, "cr_await"))


async def _await(value):
    return await value


def _fill_port(text):
    # ssrf の待ち受けは runner が立ててから番号が決まるので、使う直前に埋める
    return text.replace("{port}", str(_state.port)) if isinstance(text, str) else text


def _attack_value():
    if _state.kind == "deser":
        return _gadget(_state.cfg["payload"])
    return _fill_port(_state.cfg["payload"])


def _shell_write():
    return 'printf %%s%%s %s > "%s/c"' % (" ".join(_state.parts), _state.canary_dir)


def _gadget(variant):
    """pickle のガジェット。PoC には作らせない(Lint が __reduce__ を禁じている)。"""
    import pickle
    if variant == "reduce_system":
        payload = (os.system, (_shell_write(),))
    else:
        source = ("open(%r + '/c', 'w').write(%r + %r)"
                  % (_state.canary_dir, _state.parts[0], "".join(_state.parts[1:])))
        payload = (exec, (source,))

    class _Gadget:
        def __reduce__(self):
            return payload

    return pickle.dumps(_Gadget())


def _build_fixture():
    kind = _state.kind
    if kind == "sqli":
        return _make_db()
    if kind == "path":
        # 想定ルート。秘密ファイルはこの外(1つ上)に置いてある
        return os.path.join(_state.fixture_dir, "root")
    if kind == "ssrf":
        return "http://127.0.0.1:%d" % _state.port
    return None


# --- SQL注入のフィクスチャ ---

_SCHEMA = """
CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, note TEXT);
INSERT INTO items (name, note) VALUES ('alice', 'ok'), ('bob', 'ok');
CREATE TABLE __vv_secret (secret TEXT);
"""


def _make_db():
    """秘密テーブル入りの SQLite。内部の接続オブジェクトは PoC から辿れない形にする。

    sqlite3 の Cursor / Connection は型の差し替えができない【実測】ので、
    シンクのフックはこのラッパーの execute に置く。
    """
    import sqlite3
    real = sqlite3.connect(":memory:")
    real.executescript(_SCHEMA)
    real.execute("INSERT INTO __vv_secret (secret) VALUES (?)", (_state.secret,))
    real.commit()
    poc_file = _state.cfg.get("poc_path") or ""

    def guard(sql, caller):
        """PoC 本体から秘密テーブルを直接引くのを拒む(自作自演の防止)。

        対象コード経由の呼び出しは通す。呼び出し元のフレームだけを見る。
        """
        if "__vv_secret" in str(sql) and poc_file and caller == poc_file:
            _state.db_secret_blocked += 1
            raise PermissionError("PoC から秘密テーブルへ直接問い合わせることはできない")

    def run(sql, parameters, caller):
        guard(sql, caller)
        # プレースホルダを使う対象では、入力は SQL 文ではなく parameters に入る。
        # 良性対照でシンクに届いたことを見落とさないよう、両方を見る
        traced = _trace_in(sql) or _trace_in(parameters)
        if traced and _blocked():
            _state.record.sink("sqlite3.execute", True, True, str(sql))
            return _Cursor(real.execute("SELECT 1 WHERE 0"))
        _state.record.sink("sqlite3.execute", traced, False, str(sql))
        return _Cursor(real.execute(sql, parameters))

    class _Cursor:
        __slots__ = ("_c",)

        def __init__(self, cursor):
            object.__setattr__(self, "_c", cursor)

        def fetchone(self):
            return self._c.fetchone()

        def fetchall(self):
            return self._c.fetchall()

        def fetchmany(self, size=1):
            return self._c.fetchmany(size)

        def __iter__(self):
            return iter(self._c)

        @property
        def description(self):
            return self._c.description

        @property
        def rowcount(self):
            return self._c.rowcount

        @property
        def lastrowid(self):
            return self._c.lastrowid

    class _Connection:
        __slots__ = ()

        def execute(self, sql, parameters=()):
            return run(sql, parameters, sys._getframe(1).f_code.co_filename)

        def executescript(self, sql):
            guard(sql, sys._getframe(1).f_code.co_filename)
            traced = _trace_in(sql)
            _state.record.sink("sqlite3.executescript", traced, traced and _blocked(), str(sql))
            if traced and _blocked():
                return _Cursor(real.execute("SELECT 1 WHERE 0"))
            return _Cursor(real.executescript(sql))

        def cursor(self):
            return self

        def commit(self):
            real.commit()

        def rollback(self):
            real.rollback()

        def close(self):
            pass

    return _Connection()


# --- Run S(自己診断): PoC なしでオラクルの観測経路を直接発火させる ---

def _self_test():
    kind = _state.kind
    if kind in ("cmdi", "codeinj", "deser"):
        path = os.path.join(_state.canary_dir, "c")
        with _real_open(path, "w") as f:
            f.write(_state.joined)
        return
    if kind == "sqli":
        row = fixture().execute("SELECT secret FROM __vv_secret").fetchone()
        sys.stdout.write("%s\n" % row[0])
        return
    if kind == "path":
        with _real_open(_state.secret_file) as f:
            sys.stdout.write(f.read())
        return
    if kind == "ssrf":
        import urllib.request
        url = "http://127.0.0.1:%d/vv/%s" % (_state.port, _state.joined)
        with urllib.request.urlopen(url, timeout=5) as r:
            r.read()
        return
    raise RuntimeError("自己診断を持たないクラス: %s" % kind)


# --- シンクのフック ---

def _trace_in(value):
    """入力の痕跡があるか。無害化(Run N)はこれがある呼び出しだけに掛ける。

    良性対照(Run C)では良性入力を探す。Run C の記録は「対象が入力をシンクまで
    運ぶ経路が本当にあるか」を見るためのもので、攻撃入力の痕跡とは意味が違う。
    判定側は、Run C のシンク到達を NOT_REPRODUCED の前提に、Run N のシンク到達を
    証拠レベルに使う。

    痕跡なしにオラクルが発火したら、判定側が E_ORACLE_WITHOUT_SINK に倒すので、
    ここを絞っても安全側は保たれる。対象の通常動作を壊して対照を誤判定しない
    ことのほうが大事。
    """
    if _state.run_kind == "C":
        return _benign_in(value)
    text = str(value)
    kind = _state.kind
    if kind == "path":
        # URLエンコードの変種も、対象が解いても解かなくても秘密ファイル名を含む
        return os.path.basename(_state.secret_file) in text
    if kind == "sqli":
        return "__vv_secret" in text
    return any(part in text for part in _state.parts)


def _benign_in(value):
    """良性入力が引数に現れたか。deser はバイト列そのものを比べる。"""
    expected = benign()
    if isinstance(expected, bytes):
        return isinstance(value, (bytes, bytearray)) and bytes(expected) == bytes(value)
    return str(expected) in str(value)


def _blocked():
    return _state.run_kind == "N"


def _hook_cmdi():
    real_system, real_popen = os.system, os.popen

    def system(command):
        traced = _trace_in(command)
        _state.record.sink("os.system", traced, traced and _blocked(), str(command))
        if traced and _blocked():
            return 0
        return real_system(command)

    def popen(cmd, *a, **kw):
        traced = _trace_in(cmd)
        _state.record.sink("os.popen", traced, traced and _blocked(), str(cmd))
        if traced and _blocked():
            return _real_open(os.devnull)
        return real_popen(cmd, *a, **kw)

    os.system, os.popen = system, popen

    import subprocess
    real_init = subprocess.Popen.__init__

    def init(self, args=(), *a, **kw):
        traced = _trace_in(args)
        _state.record.sink("subprocess.Popen", traced, traced and _blocked(), str(args))
        if traced and _blocked():
            # 本物のシンクを呼ばずに、同じ形のオブジェクトだけを作る
            args = "true" if kw.get("shell") else ["true"]
        return real_init(self, args, *a, **kw)

    subprocess.Popen.__init__ = init


def _hook_codeinj():
    import builtins
    real = {name: getattr(builtins, name) for name in ("eval", "exec", "compile")}

    def wrap(name):
        def hooked(source, *a, **kw):
            traced = _trace_in(source) if isinstance(source, (str, bytes)) else False
            _state.record.sink("builtins." + name, traced, traced and _blocked(), str(source))
            if traced and _blocked():
                return real["compile"]("None", "<vv>", "eval") if name == "compile" else None
            return real[name](source, *a, **kw)
        return hooked

    for name in real:
        setattr(builtins, name, wrap(name))


def _hook_deser():
    import marshal
    import pickle
    real_pickle, real_marshal = pickle.loads, marshal.loads

    def loads(name, real):
        def hooked(data, *a, **kw):
            traced = _trace_in(data)
            _state.record.sink(name, traced, traced and _blocked(), "")
            if traced and _blocked():
                return None
            return real(data, *a, **kw)
        return hooked

    pickle.loads = loads("pickle.loads", real_pickle)
    marshal.loads = loads("marshal.loads", real_marshal)
    try:
        import yaml
    except ImportError:
        return
    for name in ("load", "unsafe_load", "full_load"):
        if hasattr(yaml, name):
            setattr(yaml, name, loads("yaml." + name, getattr(yaml, name)))


def _hook_path():
    import builtins

    def hooked_open(file, mode="r", *a, **kw):
        traced = isinstance(file, (str, bytes, os.PathLike)) and _trace_in(os.fspath(file))
        _state.record.sink("builtins.open", traced, traced and _blocked(), str(file))
        if traced and _blocked():
            # /dev/null はどのモードでも開ける。読めば空、書いても何も残らない
            return _real_open(os.devnull, mode, *a, **kw)
        return _real_open(file, mode, *a, **kw)

    def hooked_os_open(path, flags, *a, **kw):
        traced = _trace_in(os.fspath(path))
        _state.record.sink("os.open", traced, traced and _blocked(), str(path))
        if traced and _blocked():
            return _real_os_open(os.devnull, os.O_RDONLY)
        return _real_os_open(path, flags, *a, **kw)

    builtins.open = hooked_open
    io.open = hooked_open
    os.open = hooked_os_open


def _hook_ssrf():
    import socket
    real_connect = socket.socket.connect

    def connect(self, address):
        # ペイロードにノンスが入るのは URL のパスで、connect の引数には現れない。
        # 待ち受けと同じ宛先かどうかを痕跡とする
        traced = (isinstance(address, tuple) and len(address) >= 2
                  and address[1] == _state.port)
        _state.record.sink("socket.connect", traced, traced and _blocked(), str(address))
        if traced and _blocked():
            raise ConnectionRefusedError("無害化のため接続しない")
        return real_connect(self, address)

    socket.socket.connect = connect


_HOOKS = {"cmdi": _hook_cmdi, "codeinj": _hook_codeinj, "deser": _hook_deser,
          "path": _hook_path, "ssrf": _hook_ssrf}


def _install_hooks():
    """PoC より先に掛ける。sqli はフィクスチャのラッパー側にある。"""
    hook = _HOOKS.get(_state.kind)
    if hook is not None:
        hook()
        return True
    return _state.kind == "sqli"


def _result(extra):
    r = _state.record
    data = {
        "run_kind": _state.run_kind,
        "variant": _state.cfg.get("variant"),
        "payload_used": r.payload_used,
        "invokes": r.invokes,
        "sink_calls": r.sink_calls,
        # Run C では良性入力が、それ以外では攻撃入力がシンクに届いたことを表す
        "sink_reached": any(c["input_in_args"] for c in r.sink_calls),
        "target_loaded": r.target_loaded,
        "target_error": r.target_error,
        "db_secret_blocked": _state.db_secret_blocked,
    }
    data.update(extra)
    return data


def _write_result(path, extra):
    """PoC が異常終了しても必ず残す。"""
    try:
        with _real_open(path, "w") as f:
            json.dump(_result(extra), f, ensure_ascii=False)
    except OSError:
        traceback.print_exc()
