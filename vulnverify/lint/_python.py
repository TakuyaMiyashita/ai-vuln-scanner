"""Python の PoC の検査。ast で判定するので、コメントや文字列の中の名前には反応しない。

標準ライブラリは許可リスト方式で、載っていないものはすべて違反にする。

限界: 名前の対応は import 文だけから作り、代入の先は追わない。対象モジュールを
別名の変数に入れてから添字で辿るような書き方は見逃し得る。到達しない場所で
harness.payload() を呼ぶだけの PoC も見分けない。これらは実行時の検査で落とす。
"""
from __future__ import annotations

import ast
import sys
import warnings

from ._common import (HARNESS_API, HARNESS_MODULES, PocSyntaxError, Violation, canary_in_text,
                      missing_payload, missing_target, nonce_in_source)

SAFE_STDLIB = frozenset("""
    __future__ abc array base64 binascii bisect calendar cmath collections colorsys
    contextlib copy csv dataclasses datetime decimal difflib enum fractions functools
    hashlib heapq hmac html itertools json keyword math numbers random re secrets
    statistics string struct textwrap time traceback typing unicodedata uuid zlib
    zoneinfo
""".split())

# 一部の機能だけ許すモジュール: 直下で使ってよい名前
RESTRICTED_STDLIB = {
    "asyncio": frozenset({"run", "gather", "sleep", "wait_for", "create_task", "Event", "Lock",
                          "Queue", "Future", "TimeoutError", "CancelledError", "iscoroutine",
                          "iscoroutinefunction"}),
    "importlib": frozenset({"import_module"}),
    "io": frozenset({"BytesIO", "StringIO", "TextIOWrapper", "BufferedReader"}),
    "os": frozenset({"path", "environ", "getcwd", "sep", "linesep", "name", "fspath",
                     "PathLike"}),
    "pathlib": frozenset({"Path", "PurePath", "PosixPath", "PurePosixPath", "PureWindowsPath"}),
    "sys": frozenset({"path", "argv", "exit", "stdin", "stdout", "stderr", "version",
                      "version_info", "platform", "maxsize"}),
    "types": frozenset({"SimpleNamespace", "MappingProxyType"}),
    "urllib": frozenset({"parse"}),
}

# 他のモジュール(対象を含む)の属性として辿ることも許さないもの。
# importer.os.system(...) は対象の処理を通らず、シンクを自分で呼ぶのと同じ
SINK_MODULES = frozenset("""
    builtins codecs ctypes importlib io linecache marshal multiprocessing nt os pickle posix
    pty runpy shutil socket sqlite3 subprocess sys _io _pickle _posixsubprocess _socket
    _sqlite3 cloudpickle dill
""".split())

FORBIDDEN_THIRD_PARTY = frozenset("""
    aiohttp cloudpickle dill httpx jsonpickle paramiko pexpect psutil ptyprocess requests sh
    urllib3 yaml
""".split())

FORBIDDEN_BUILTINS = frozenset("""
    eval exec compile open breakpoint globals locals vars getattr __import__ __builtins__
    __loader__ __spec__
""".split())

FORBIDDEN_ATTRS = frozenset("""
    __subclasses__ __globals__ __builtins__ __code__ __closure__ __getattribute__ __mro__
    __bases__ __base__ __loader__ __spec__ __dict__ __import__ __reduce__ __reduce_ex__
    read_text read_bytes write_text write_bytes
    subprocess_exec subprocess_shell create_subprocess_exec create_subprocess_shell
""".split())


def _is_sink_module(attr: str) -> bool:
    # random._os のように、_ を付けて取り込んでいる標準モジュールがある
    return attr in SINK_MODULES or attr.lstrip("_") in SINK_MODULES


def _fold(node: ast.AST) -> str | None:
    """定数だけでできた文字列式(+、f文字列、"".join)を畳み込む。"""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("latin-1")
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold(node.left)
        right = _fold(node.right) if left is not None else None
        return None if right is None else left + right
    elif isinstance(node, ast.JoinedStr):
        parts = [_fold(v.value if isinstance(v, ast.FormattedValue) else v) for v in node.values]
        return None if None in parts else "".join(parts)
    elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
          and node.func.attr == "join" and len(node.args) == 1
          and isinstance(node.args[0], (ast.List, ast.Tuple))):
        parts = [_fold(node.func.value), *map(_fold, node.args[0].elts)]
        return None if None in parts else parts[0].join(parts[1:])
    return None


class _Checker(ast.NodeVisitor):
    def __init__(self, targets: tuple[str, ...], nonces: tuple[str, ...]):
        self.targets = targets
        self.nonces = nonces
        self.found: list[Violation] = []
        self.bindings: dict[str, set[str]] = {}     # 名前 -> import で指し得るもの
        self.payload_called = False
        self.target_used = False
        self.uses_pathlib = False

    def add(self, node: ast.AST, message: str, rule: str = "forbidden-api"):
        self.found.append(Violation(rule, getattr(node, "lineno", 0), message))

    # --- モジュールの分類 ---

    def _target_prefix(self, path: str) -> str | None:
        """path が対象の中を指すなら、一致した対象名を返す。"""
        if path.split(".")[0] in SINK_MODULES:
            return None     # 対象のファイル名が os.py などでも、標準モジュールとの区別がつかない
        return next((t for t in self.targets if path == t or path.startswith(t + ".")), None)

    def _is_target(self, path: str) -> bool:
        root = path.split(".")[0]
        if root in HARNESS_MODULES:
            return False
        if self.targets:
            # import pkg の後に pkg.mod.f を呼ぶ形があるので、親パッケージも認める
            return (self._target_prefix(path) is not None
                    or any(t.startswith(path + ".") for t in self.targets))
        return root not in sys.stdlib_module_names

    def check_path(self, node: ast.AST, path: str, *, importing: bool = False):
        """解決できたドット区切りの名前(例 os.path.join)を検査する。"""
        parts = path.split(".")
        root, rest = parts[0], parts[1:]
        prefix = self._target_prefix(path)
        if root in HARNESS_MODULES:
            if rest and rest[0] not in HARNESS_API:
                self.add(node, f"{path} はハーネスの公開APIではない", "harness")
            elif not rest and not importing:
                self.add(node, "ハーネスは harness.<API> の形で直接使う", "harness")
            return
        if prefix is not None:
            rest = path[len(prefix):].strip(".").split(".")
        elif root in SAFE_STDLIB or root in RESTRICTED_STDLIB:
            allowed = RESTRICTED_STDLIB.get(root)
            if rest and allowed is not None and rest[0] not in allowed:
                self.add(node, f"{path} は使えない")
                return
            if not rest and not importing:
                self.add(node, f"モジュール {root} を値として渡せない(使う属性が分からなくなる)")
                return
            if "open" in rest:
                self.add(node, f"{path} は使えない")
                return
        elif root in sys.stdlib_module_names:
            hint = "(DBは harness.fixture() を使う)" if root == "sqlite3" else ""
            self.add(node, f"{path} は使えない{hint}")
            return
        elif root in FORBIDDEN_THIRD_PARTY:
            self.add(node, f"{path} は使えない")
            return
        if any(map(_is_sink_module, rest)):
            self.add(node, f"{path}: 他のモジュール経由でシンクを直接参照している")

    # --- 名前の解決 ---

    def _dynamic_import(self, node: ast.AST) -> str | None:
        """import_module("x") / __import__("x") なら読み込むモジュール名を返す。"""
        if not isinstance(node, ast.Call) or not node.args:
            return None
        func = node.func
        if isinstance(func, ast.Name) and func.id == "__import__":
            name = _fold(node.args[0])
            return name.split(".")[0] if name else None
        if "importlib.import_module" in self.resolve(func):
            return _fold(node.args[0]) or None
        return None

    def resolve(self, node: ast.AST) -> set[str]:
        if isinstance(node, ast.Name):
            return self.bindings.get(node.id, set())
        if isinstance(node, ast.Attribute):
            return {f"{p}.{node.attr}" for p in self.resolve(node.value)}
        module = self._dynamic_import(node)
        return {module} if module else set()

    def _use(self, node: ast.AST, paths: set[str]):
        for path in paths:
            self.check_path(node, path)
            if path == "importlib.import_module":   # 呼び出しは visit_Call が扱う
                self.add(node, "import_module は値として渡さず直接呼ぶ")
            if self._is_target(path):
                self.target_used = True

    # --- import ---

    def collect_imports(self, tree: ast.AST):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self._import(node, a.name)
                    path = a.name if a.asname else a.name.split(".")[0]
                    self.bindings.setdefault(a.asname or path, set()).add(path)
            elif isinstance(node, ast.ImportFrom):
                module = "." * node.level + (node.module or "")
                if node.level == 0:
                    self._import(node, module)
                for a in node.names:
                    if a.name == "*":
                        self.add(node, "import * は使えない(取り込む名前が分からない)")
                        continue
                    # 相対importは標準モジュールになり得ないので、先頭の点を落として扱う
                    path = f"{module}.{a.name}".lstrip(".")
                    self.check_path(node, path, importing=True)
                    self.bindings.setdefault(a.asname or a.name, set()).add(path)
        for name, paths in self.bindings.items():
            harness = {p for p in paths if p.split(".")[0] in HARNESS_MODULES}
            if harness and harness != paths:
                self.found.append(Violation("harness", 0, f"{name} を別の import で上書きしている"))

    def _import(self, node: ast.AST, module: str):
        self.check_path(node, module, importing=True)
        if module.split(".")[0] == "pathlib":
            self.uses_pathlib = True

    # --- 走査 ---

    def _check_attr(self, node: ast.AST, attr: str):
        if attr in FORBIDDEN_ATTRS:
            self.add(node, f".{attr} は使えない")
        elif _is_sink_module(attr):
            self.add(node, f".{attr}: 他のモジュール経由でシンクを直接参照している")

    def visit_Attribute(self, node: ast.Attribute):
        if node.attr in FORBIDDEN_ATTRS:
            self.add(node, f".{node.attr} は使えない")
        paths = self.resolve(node)
        if paths:
            if not isinstance(node.ctx, ast.Load) and any(
                    p.split(".")[0] in HARNESS_MODULES for p in paths):
                self.add(node, "ハーネスを書き換えている", "harness")
            self._use(node, paths)
            base = node.value       # 途中の属性名だけを確かめる。検査済みの根には降りない
            while isinstance(base, ast.Attribute):
                if base.attr in FORBIDDEN_ATTRS:
                    self.add(base, f".{base.attr} は使えない")
                base = base.value
            return
        self._check_attr(node, node.attr)
        if node.attr == "open" and self.uses_pathlib:
            self.add(node, ".open は使えない(秘密ファイルは対象に読ませる)")
        self.visit(node.value)

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load):
            if node.id in self.bindings:
                self._use(node, self.bindings[node.id])
            elif node.id in FORBIDDEN_BUILTINS:
                self.add(node, f"{node.id} は使えない(対象コードを呼んだ先で使われるのはよい)")
        else:
            self._check_rebind(node, node.id)

    def _check_rebind(self, node: ast.AST, name: str):
        if any(p.split(".")[0] in HARNESS_MODULES for p in self.bindings.get(name, ())):
            self.add(node, f"{name} を別のもので上書きしている", "harness")

    def visit_Call(self, node: ast.Call):
        func = node.func
        if "harness.payload" in {self._canonical(p) for p in self.resolve(func)}:
            self.payload_called = True
        if "harness.target" in {self._canonical(p) for p in self.resolve(func)}:
            self.target_used = True

        module = self._dynamic_import(node)
        if module is not None:
            self._import(node, module)
            self._use(node, {module})
            rest = node.args[1:]
        elif "importlib.import_module" in self.resolve(func):
            self.add(node, "モジュール名が定数でない import は使えない")
            rest = node.args
        elif isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2:
            name = _fold(node.args[1])
            if name is None:
                self.add(node, "属性名が定数でない getattr は使えない")
                rest = node.args
            else:
                # getattr(x, "y") は x.y と書いたものとして検査する
                self.visit(ast.copy_location(
                    ast.Attribute(node.args[0], name, ast.Load()), node))
                rest = node.args[2:]
        else:
            self.visit(func)
            rest = node.args
        for child in (*rest, *node.keywords):
            self.visit(child)
        self._check_text(node)

    @staticmethod
    def _canonical(path: str) -> str:
        root, _, rest = path.partition(".")
        return f"harness.{rest}" if root in HARNESS_MODULES else path

    def _visit_def(self, node):
        self._check_rebind(node, node.name)
        if node.name in ("__reduce__", "__reduce_ex__"):
            self.add(node, "デシリアライズのガジェットは PoC で作らず harness.payload() を使う")
        self.generic_visit(node)

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _visit_def

    def visit_arg(self, node: ast.arg):
        self._check_rebind(node, node.arg)
        self.generic_visit(node)

    # --- 文字列 ---

    def _check_text(self, node: ast.AST):
        text = _fold(node)
        if text is not None:
            self.found += canary_in_text(text, node.lineno, self.nonces)

    def visit_Expr(self, node: ast.Expr):
        if isinstance(node.value, ast.Constant):
            return      # docstring や、文字列だけの文(コメント代わり)
        self.generic_visit(node)

    def _visit_text(self, node: ast.AST):
        self._check_text(node)
        self.generic_visit(node)

    visit_Constant = visit_BinOp = visit_JoinedStr = _visit_text


def check_python(source: str, targets: tuple[str, ...],
                 nonces: tuple[str, ...]) -> list[Violation]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")     # PoC 内の不正なエスケープなどの警告
            tree = ast.parse(source)
        checker = _Checker(targets, nonces)
        checker.collect_imports(tree)
        checker.visit(tree)
    except SyntaxError as e:
        raise PocSyntaxError(f"構文エラー: {e.msg}", e.lineno or 0) from e
    except (ValueError, RecursionError, MemoryError) as e:
        raise PocSyntaxError(f"構文を解析できない: {type(e).__name__}") from e
    found = checker.found + nonce_in_source(source, nonces)
    if not checker.payload_called:
        found.append(missing_payload())
    if not checker.target_used:
        found.append(missing_target())
    return found
