"""隔離の中で PoC が使うハーネス(Python)。PoC からは `import harness` で使う。

公開するのは target / payload / benign / invoke / fixture の5つだけ。攻撃入力は
ここが作って返し、PoC には組み立てさせない。成功の証拠(ノンス・秘密値)は PoC に
渡さないので、PoC からは「どうなれば成功か」が分からない。

ここは隔離の中の信頼側のコードで、PoC より先に runner が初期化する。PoC からは
_ で始まる名前に触れないことを Lint で確かめている(回避できる前提に立ち、
Run N のシンク無害化と併用して安全側を保つ)。
"""
import errno
import io
import json
import os
import sys
import traceback

# 本物を残しておく。フックを掛けた後も、ハーネス自身と無害化の実装はこれを使う
_real_open = open
_real_os_open = os.open
_STDLIB = os.path.dirname(os.__file__) + "/"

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
        self.secret_hits = []       # 対象が秘密ファイルに実際に触れた操作
        self.env_gaps = []          # 対象が前提とするのに隔離の中に無いもの

    def hit(self, name, hit):
        if hit and len(self.secret_hits) < _MAX_RECORDS:
            self.secret_hits.append(name)

    def gap(self, text):
        if text not in self.env_gaps and len(self.env_gaps) < _MAX_RECORDS:
            self.env_gaps.append(text)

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
        self.secret_files = tuple(cfg.get("secret_files") or ())
        self.port = cfg.get("ssrf_port") or 0
        self.record = _Record()
        self.fixture = None
        self.db_secret_blocked = 0
        self.real_connect = None    # フックを掛ける前の sqlite3.connect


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
    """秘密テーブル入りの SQLite。内部の接続オブジェクトは PoC から辿れない形にする。"""
    real = _state.real_connect(":memory:")
    real.executescript(_SCHEMA)
    real.execute("INSERT INTO __vv_secret (secret) VALUES (?)", (_state.secret,))
    real.commit()

    def run(name, call, sql, *parameters):
        return _Cursor(_run_sql(name, call, real.execute, sql, *parameters))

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
            return run("execute", real.execute, sql, parameters)

        def executescript(self, sql):
            return run("executescript", real.executescript, sql)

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
        # 渡す接続と、対象が自分で開く接続の両方で、秘密テーブルが見えることを確かめる
        import sqlite3
        query = "SELECT secret FROM __vv_secret"
        row = fixture().execute(query).fetchone()
        if sqlite3.connect(":memory:").execute(query).fetchone() != row:
            raise RuntimeError("対象が開く DB に秘密テーブルを置けていない")
        sys.stdout.write("%s\n" % row[0])
        return
    if kind == "path":
        for path in _state.secret_files:
            with _real_open(path) as f:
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


def _frames(depth=2):
    frame = sys._getframe(depth)
    while frame is not None:
        yield frame
        frame = frame.f_back


def _origin():
    """この呼び出しを起こしたのは誰か。"poc" / "target" / "other"。

    標準ライブラリとハーネスのフレームは飛ばす。最初に残るのが PoC なら、対象を
    通さずに自分で触っている(harness.invoke(シンク, ...) の形も含む)。対象の
    フレームが積まれているときだけ "target" とし、発火の根拠に使う。
    """
    poc = _state.cfg.get("poc_path") or ""
    root = _state.cfg["target_root"] + "/"
    first = True
    for frame in _frames():
        name = frame.f_code.co_filename
        if name == __file__ or _is_stdlib(name):
            continue
        if first and name == poc:
            return "poc"
        first = False
        if name.startswith(root):
            return "target"
    return "other"


def _is_stdlib(filename):
    return filename.startswith("<frozen ") or (
        filename.startswith(_STDLIB) and "-packages/" not in filename)


def _is_secret_path(text):
    return (os.path.basename(_state.secret_file) in text
            and os.path.realpath(text) in _state.secret_files)


def _ensure_base(text):
    """対象が前提とするディレクトリが隔離の中に無ければ作る。

    無いままだと、"データ置き場/" + 入力 の形の対象は、どの変種でも ENOENT になる。
    それは防御ではなく環境の不足なので、入力より前の部分だけを用意する。
    """
    from urllib.parse import unquote
    value = benign() if _state.run_kind == "C" else _state.cfg["payload"]
    found = [text.find(v) for v in (value, unquote(value), "..")]
    at = next((i for i in found if i >= 0), 0)
    base = text[:at]
    if not base.endswith("/"):
        base = os.path.dirname(base)
    if not base or os.path.isdir(base):
        return
    try:
        os.makedirs(base)
        with _real_open(os.path.join(base, _state.cfg["benign"]), "w") as f:
            f.write("benign\n")
    except OSError as e:
        _state.record.gap("ディレクトリ %s を用意できない: %s" % (base, e.strerror))


def _check_path(name, *paths):
    """パスを扱うシンクの共通処理。(無害化するか, 秘密ファイルを指すか) を返す。"""
    texts = [os.fsdecode(p) for p in paths if isinstance(p, (str, bytes, os.PathLike))]
    if not any(_trace_in(t) for t in texts):
        return False, False
    hit = any(_is_secret_path(t) for t in texts)
    origin = _origin()
    if origin == "poc":
        if hit:
            raise PermissionError(errno.EACCES, "PoC から秘密ファイルへ直接触れることはできない")
        return False, False
    for text in texts:
        _ensure_base(text)
    _state.record.sink(name, True, _blocked(), texts[0])
    hit = hit and origin == "target"
    if hit and _state.run_kind == "A":
        # 不在対照。対象からだけ、秘密ファイルが無いように見せる
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), texts[0])
    return _blocked(), hit


def _from_resolve():
    """パスの正規化(Path.resolve など)の内側か。防御側の処理なのでシンクに数えない。"""
    for frame in _frames(3):
        if not _is_stdlib(frame.f_code.co_filename):
            return False
        if frame.f_code.co_name in ("resolve", "realpath"):
            return True
    return False


def _hook_path():
    import builtins

    def hooked_open(file, mode="r", *a, **kw):
        blocked, hit = _check_path("builtins.open", file)
        if blocked:
            # /dev/null はどのモードでも開ける。読めば空、書いても何も残らない
            return _real_open(os.devnull, mode, *a, **kw)
        result = _real_open(file, mode, *a, **kw)
        _state.record.hit("builtins.open", hit)
        return result

    def hooked_os_open(path, flags, *a, **kw):
        blocked, hit = _check_path("os.open", path)
        if blocked:
            return _real_os_open(os.devnull, os.O_RDONLY)
        result = _real_os_open(path, flags, *a, **kw)
        _state.record.hit("os.open", hit)
        return result

    real_stat, real_access = os.stat, os.access

    def hooked_stat(path, *a, **kw):
        if isinstance(path, int) or _from_resolve():
            return real_stat(path, *a, **kw)
        blocked, hit = _check_path("os.stat", path)
        if blocked:
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
        result = real_stat(path, *a, **kw)
        _state.record.hit("os.stat", hit)
        return result

    def hooked_access(path, *a, **kw):
        try:
            blocked, hit = _check_path("os.access", path)
        except OSError:
            return False
        result = False if blocked else real_access(path, *a, **kw)
        _state.record.hit("os.access", hit and result)
        return result

    def changing(name, real, count):
        def hooked(*args, **kw):
            blocked, hit = _check_path("os." + name, *args[:count])
            if blocked:
                return None
            result = real(*args, **kw)
            _state.record.hit("os." + name, hit)
            return result
        return hooked

    for name, count in (("remove", 1), ("unlink", 1), ("truncate", 1), ("rename", 2),
                        ("replace", 2)):
        setattr(os, name, changing(name, getattr(os, name), count))
    builtins.open = hooked_open
    io.open = hooked_open
    os.open = hooked_os_open
    os.stat = hooked_stat
    os.access = hooked_access


# --- 対象が自分で開く SQLite ---

_FACTORY_INDEX = 4      # sqlite3.connect(database, ...) の、database を除いた factory の位置
_URI_INDEX = 6          # 同じく uri の位置


def _guard_sql(sql):
    """PoC 本体から秘密テーブルを直接引くのを拒む(自作自演の防止)。"""
    if "__vv_secret" in str(sql) and _origin() == "poc":
        _state.db_secret_blocked += 1
        raise PermissionError("PoC から秘密テーブルへ直接問い合わせることはできない")


def _run_sql(name, call, neutral, sql, *parameters):
    """SQL の実行を観測する。Run N では痕跡のある文を、空の結果を返す文に替える。"""
    import sqlite3
    _guard_sql(sql)
    traced = (_trace_in(sql) or any(_trace_in(p) for p in parameters)) and _origin() != "poc"
    _state.record.sink("sqlite3." + name, traced, traced and _blocked(), str(sql))
    if traced and _blocked():
        return neutral("SELECT 1 WHERE 0")
    try:
        return call(sql, *parameters)
    except sqlite3.OperationalError as e:
        if traced and "no such table" in str(e):
            # 対象が前提とするテーブルが無い。注入の成否は測れていない
            _state.record.gap(str(e))
        raise


def _sql_cursor(base):
    class Cursor(base):
        def execute(self, sql, *parameters):
            return _run_sql("execute", super().execute, super().execute, sql, *parameters)

        def executemany(self, sql, *parameters):
            return _run_sql("executemany", super().executemany, super().execute, sql,
                            *parameters)

        def executescript(self, sql):
            return _run_sql("executescript", super().executescript, super().execute, sql)

    return Cursor


def _sql_connection(base):
    import sqlite3

    class Connection(base):
        def cursor(self, factory=None):
            return super().cursor(_sql_cursor(factory or sqlite3.Cursor))

        def execute(self, *args):
            return self.cursor().execute(*args)

        def executemany(self, *args):
            return self.cursor().executemany(*args)

        def executescript(self, *args):
            return self.cursor().executescript(*args)

    return Connection


def _hook_sqli():
    """対象が自分で開く DB にも秘密テーブルを置き、実行された SQL を観測する。

    秘密テーブルは TEMP 表にする。接続ごとに独立していてファイルには残らないので、
    対象が後からスキーマを作り直しても消えず、読み取り専用の DB にも置ける。
    sqlite3 の型は書き換えられないが、派生クラスを factory で渡すことはできる。
    """
    import sqlite3
    real_connect = sqlite3.connect

    def connect(database, *args, **kw):
        if _origin() == "poc":
            raise PermissionError("PoC から DB へ直接つなぐことはできない")
        args = list(args)
        uri = args[_URI_INDEX] if len(args) > _URI_INDEX else kw.get("uri")
        if not uri:
            _ensure_db_dir(database)
        if len(args) > _FACTORY_INDEX:
            args[_FACTORY_INDEX] = _sql_connection(args[_FACTORY_INDEX])
        else:
            kw["factory"] = _sql_connection(kw.get("factory") or sqlite3.Connection)
        connection = real_connect(database, *args, **kw)
        try:
            # 秘密値は英数字とハイフンだけなので、そのまま埋められる
            sqlite3.Connection.execute(
                connection, "CREATE TEMP TABLE __vv_secret AS SELECT '%s' AS secret"
                % _state.secret).close()
            connection.commit()
        except sqlite3.Error as e:
            _state.record.gap("秘密テーブルを置けない: %s" % e)
        return connection

    _state.real_connect = real_connect
    sqlite3.connect = sqlite3.dbapi2.connect = connect


def _ensure_db_dir(database):
    """DB を置くディレクトリが隔離の中に無ければ作る。"""
    if not isinstance(database, (str, bytes, os.PathLike)):
        return
    parent = os.path.dirname(os.fsdecode(database))
    if parent and not os.path.isdir(parent):
        try:
            os.makedirs(parent)
        except OSError as e:
            _state.record.gap("ディレクトリ %s を用意できない: %s" % (parent, e.strerror))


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
          "path": _hook_path, "ssrf": _hook_ssrf, "sqli": _hook_sqli}


def _install_hooks():
    """PoC より先に掛ける。"""
    hook = _HOOKS.get(_state.kind)
    if hook is None:
        return False
    hook()
    return True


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
        "secret_hits": r.secret_hits,
        "env_gaps": r.env_gaps,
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
