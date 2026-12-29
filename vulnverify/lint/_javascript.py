"""JavaScript の PoC の検査。標準ライブラリだけで書くための簡易な字句判定。

コメント、文字列、テンプレート、正規表現を字句として区別するので、その中に
シンクの名前が現れても反応しない。区別を決められない書き方(} の直後の / など)は
見逃しを避けるため違反にする。

限界: 構文木を作らないので、次は判定できない。
- 値の流れ。obj["ev" + "al"] のような計算された名前や、変数に入れた関数の行き先
- スコープ。局所変数の名前がシンクと同じ場合は違反にする(安全側の誤検知)
- 構文エラー全般。閉じていない文字列やコメントだけを構文エラーとして返す
- 対象を読み込んだ後に実際に呼んだか、harness.payload() が実行される場所にあるか
見逃しは隔離実行とシンク無害化の実行で落とす前提で、これ単独を安全の根拠にしない。
"""
from __future__ import annotations

import posixpath
import re
from typing import NamedTuple

from ._common import (CANARY_MARKERS, HARNESS_API, HARNESS_MODULES, PocSyntaxError, Violation,
                      canary_in_text, missing_payload, missing_target, nonce_in_source)

# 対象の呼び出しに要る範囲の Node 組み込みモジュール。他の組み込みはすべて違反
SAFE_BUILTINS = frozenset({
    "assert", "assert/strict", "buffer", "events", "path", "path/posix", "querystring",
    "string_decoder", "url", "util",
})
NODE_BUILTINS = SAFE_BUILTINS | frozenset("""
    _http_agent _http_client _http_common _http_incoming _http_outgoing _http_server
    _stream_duplex _stream_passthrough _stream_readable _stream_transform _stream_wrap
    _stream_writable _tls_common _tls_wrap
    async_hooks child_process cluster console constants crypto dgram diagnostics_channel dns
    domain fs http http2 https inspector module net os path/win32 perf_hooks process punycode
    readline repl stream sys timers tls trace_events tty util/types v8 vm wasi worker_threads
    zlib
""".split())

FORBIDDEN_PACKAGES = frozenset("""
    axios cross-spawn execa got node-fetch node-pty node-serialize serialize-to-js shelljs
    superagent undici vm2 ws zx
""".split())

FORBIDDEN_GLOBALS = frozenset("""
    eval Function fetch WebSocket EventSource XMLHttpRequest WebAssembly Reflect
    global globalThis
""".split())

ALLOWED_PROCESS = frozenset("""
    argv cwd env exit exitCode nextTick off on once platform stderr stdout version versions
""".split())

# この後の / は正規表現の始まり
_REGEX_AFTER = frozenset("""
    return typeof case in delete void throw new else do instanceof
""".split())
_CONTROL = frozenset({"if", "while", "for", "with"})

_NEWLINES = "\n\r\u2028\u2029"
_ID = re.compile(r"#?(?:[\w$\u200c\u200d]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})+")
_NUMBER = re.compile(
    r"0[xX][\da-fA-F_]+n?|0[bBoO][\d_]+n?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?")
_REGEX = re.compile(
    r"/(?:[^/\\\[\n\r\u2028\u2029]|\\[^\n\r\u2028\u2029]"
    r"|\[(?:[^\]\\\n\r\u2028\u2029]|\\[^\n\r\u2028\u2029])*\])+/[A-Za-z]*")
_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})"
                     r"|(\r\n|[\s\S]))")
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0",
                   "\n": "", "\r": "", "\r\n": "", "\u2028": "", "\u2029": ""}
_PUNCT = re.compile(r"===|!==|\.\.\.|=>|==|!=|<=|>=|&&|\|\||\?\?|\+\+|--|\?\.(?!\d)|[\s\S]")


class Token(NamedTuple):
    kind: str       # id / num / str / tpl(式を含むテンプレートの断片) / regex / punct
    value: str
    line: int


def _unescape(text: str) -> str:
    def one(m: re.Match) -> str:
        code = m[1] or m[2] or m[3]
        if code:
            n = int(code, 16)
            return chr(n) if n <= 0x10FFFF else "\ufffd"
        return _SIMPLE_ESCAPES.get(m[4], m[4])
    return _ESCAPE.sub(one, text)


def tokenize(src: str) -> tuple[list[Token], list[Violation]]:
    tokens: list[Token] = []
    found: list[Violation] = []
    # 開き括弧ごとに、( は制御文の条件か、{ はテンプレートの式かを覚える
    stack: list[tuple[str, bool]] = []
    closed_control = False      # 直前の ) が if (...) などの条件を閉じたか
    i, n = 0, len(src)
    # 行番号は、読み進めた範囲の改行を数えて更新する
    line, counted = 1, 0

    def line_at(pos: int) -> int:
        nonlocal line, counted
        chunk = src[counted:pos]
        line += sum(chunk.count(c) for c in _NEWLINES) - chunk.count("\r\n")
        counted = pos
        return line

    def template(start: int) -> int:
        """start からテンプレートの断片を読み、次の位置を返す。"""
        at = line_at(start)
        j = start
        while j < n and src[j] != "`" and not src.startswith("${", j):
            j += 2 if src[j] == "\\" else 1
        if j >= n:
            raise PocSyntaxError("テンプレート文字列が閉じていない", at)
        text = _unescape(src[start:j])
        if src[j] == "`":
            whole = src[start - 1] == "`"       # 式を含まなければ普通の文字列と同じ
            tokens.append(Token("str" if whole else "tpl", text, at))
            return j + 1
        tokens.append(Token("tpl", text, at))
        tokens.append(Token("punct", "${", at))
        stack.append(("{", True))
        return j + 2

    if src.startswith("#!"):
        while i < n and src[i] not in _NEWLINES:
            i += 1
    while i < n:
        c = src[i]
        if c.isspace() or c == "\ufeff":
            i += 1
            continue
        at = line_at(i)
        if src.startswith("//", i):
            while i < n and src[i] not in _NEWLINES:
                i += 1
            continue
        if src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end < 0:
                raise PocSyntaxError("コメントが閉じていない", at)
            i = end + 2
            continue
        if src.startswith("<!--", i) or (
                src.startswith("-->", i) and (not tokens or tokens[-1].line < at)):
            # スクリプトとして読むと行コメントになり、モジュールとして読むと演算子になる
            found.append(Violation("ambiguous", at, "HTML形式のコメントは使えない"))
        if c in "'\"":
            j = i + 1
            while j < n and src[j] != c:
                if src[j] in "\n\r":
                    raise PocSyntaxError("文字列が閉じていない", at)
                j += (3 if src.startswith("\\\r\n", j) else 2) if src[j] == "\\" else 1
            if j >= n:
                raise PocSyntaxError("文字列が閉じていない", at)
            tokens.append(Token("str", _unescape(src[i + 1:j]), at))
            i = j + 1
            continue
        if c == "`":
            i = template(i + 1)
            continue
        if c.isdigit() or (c == "." and src[i + 1:i + 2].isdigit()):
            m = _NUMBER.match(src, i)
            if m:
                tokens.append(Token("num", m[0], at))
                i = m.end()
                continue
        m = _ID.match(src, i)
        if m:
            tokens.append(Token("id", _unescape(m[0]), at))
            i = m.end()
            continue
        if c == "/":
            prev = tokens[-1] if tokens else None
            regex = True
            if prev is not None:
                after_dot = len(tokens) > 1 and tokens[-2].value in (".", "?.")
                if prev.kind == "punct":
                    if prev.value == "}":
                        found.append(Violation("ambiguous", at,
                                               "} の直後の / は正規表現か除算か決められない"))
                    regex = closed_control if prev.value == ")" else (
                        prev.value not in ("]", "++", "--"))
                elif prev.kind == "id" and not after_dot:
                    regex = prev.value in _REGEX_AFTER
                    if prev.value in ("await", "yield", "of"):
                        found.append(Violation("ambiguous", at,
                                               f"{prev.value} の直後の / は字句を決められない"))
                else:
                    regex = False
            if regex:
                m = _REGEX.match(src, i)
                if not m:
                    raise PocSyntaxError("正規表現が閉じていない", at)
                tokens.append(Token("regex", m[0], at))
                i = m.end()
                continue
        value = _PUNCT.match(src, i)[0]
        if value in ("(", "[", "{"):
            control = (value == "(" and bool(tokens) and tokens[-1].kind == "id"
                       and tokens[-1].value in _CONTROL
                       and not (len(tokens) > 1 and tokens[-2].value in (".", "?.")))
            stack.append((value, control))
        elif value in (")", "]", "}"):
            opener, flag = stack.pop() if stack else ("", False)
            if opener + value not in ("()", "[]", "{}"):
                raise PocSyntaxError(f"括弧の対応が取れない: {value}", at)
            if value == "}" and flag:       # テンプレートの式の終わり
                tokens.append(Token("punct", "}", at))
                i = template(i + 1)
                continue
            closed_control = flag
        # ?. は . と同じ意味で扱う
        tokens.append(Token("punct", "." if value == "?." else value, at))
        i += len(value)
    if stack:
        raise PocSyntaxError("括弧が閉じていない", line_at(n))
    return tokens, found


def _normalize(spec: str) -> str:
    """./src/webhook.js -> src/webhook"""
    path = posixpath.normpath(spec)
    while path.startswith("../"):
        path = path[3:]
    return re.sub(r"\.[cm]?[jt]s$", "", path)


class _Checker:
    def __init__(self, tokens: list[Token], targets: tuple[str, ...], nonces: tuple[str, ...]):
        self.tokens = tokens
        self.targets = [_normalize(t) for t in targets]
        self.nonces = nonces
        self.found: list[Violation] = []
        self.harness_names: set[str] = set()        # require("harness") を入れた変数
        self.api_names: dict[str, str] = {}         # 分割代入で取り出した変数 -> API名
        self.payload_called = False
        self.target_used = False

    def add(self, line: int, message: str, rule: str = "forbidden-api"):
        self.found.append(Violation(rule, line, message))

    def val(self, i: int) -> str | None:
        """記号か識別子の値。文字列リテラルの中身と取り違えないように分ける。"""
        if 0 <= i < len(self.tokens) and self.tokens[i].kind in ("id", "punct"):
            return self.tokens[i].value
        return None

    def kind(self, i: int) -> str | None:
        return self.tokens[i].kind if 0 <= i < len(self.tokens) else None

    def run(self) -> list[Violation]:
        handled = self._modules()
        for i, t in enumerate(self.tokens):
            if t.kind == "id":
                self._identifier(i, t, handled)
        self._strings()
        return self.found

    # --- モジュールの読み込み ---

    def _modules(self) -> set[int]:
        """読み込みを検査し、検査済みの require / import の位置を返す。"""
        handled = set()
        for i, t in enumerate(self.tokens):
            if t.kind != "id" or self.val(i - 1) == ".":
                continue
            call = (self.val(i + 1) == "(" and self.kind(i + 2) == "str"
                    and self.val(i + 3) in (")", ","))
            if t.value == "require" and call:
                handled.add(i)
                if self._load(self.tokens[i + 2]):
                    if self.val(i + 4) != ".":      # require("harness").payload() の結果は別物
                        self._bind_left(i)
                    self._harness_member(i + 4)
            elif t.value == "import" and call:
                handled.add(i)
                if self._load(self.tokens[i + 2]):
                    self._bind_left(i - 1 if self.val(i - 1) == "await" else i)
            elif t.value == "import" and self.val(i + 1) == ".":        # import.meta
                handled.add(i)
            elif t.value == "import" and self.val(i + 1) != "(":
                handled.add(i)
                j = i + 1
                while self.kind(j) in ("id", "punct") and self.val(j) != ";":
                    j += 1
                if self.kind(j) == "str" and self._load(self.tokens[j]):
                    self._bind_import(i + 1, j)
            elif t.value == "from" and self.kind(i + 1) == "str":       # export ... from "x"
                self._load(self.tokens[i + 1])
        return handled

    def _load(self, spec: Token) -> bool:
        """モジュール指定子を検査する。ハーネスなら True。"""
        name = spec.value
        relative = name.startswith((".", "/"))
        bare = name.removeprefix("node:")
        if not relative and (name.startswith("node:") or bare in NODE_BUILTINS
                             or bare.split("/")[0] in NODE_BUILTINS):
            if bare not in SAFE_BUILTINS:
                self.add(spec.line, f"{name} は使えない")
            return False
        path = _normalize(name)
        if path in HARNESS_MODULES:
            return True
        if self.targets:
            is_target = any(path == t or path.startswith(t + "/") or t.endswith("/" + path)
                            or (relative and path.endswith("/" + t)) for t in self.targets)
        else:
            is_target = True
        package = "/".join(name.split("/")[:2]) if name.startswith("@") else name.split("/")[0]
        if package in FORBIDDEN_PACKAGES and not (self.targets and is_target):
            self.add(spec.line, f"{name} は使えない")
        elif is_target:
            self.target_used = True
        return False

    def _bind_left(self, i: int):
        """`x = require("harness")` の左辺を登録する。"""
        if self.val(i - 1) != "=":
            return
        if self.kind(i - 2) == "id":
            self.harness_names.add(self.tokens[i - 2].value)
        elif self.val(i - 2) == "}":
            j = i - 3
            while j >= 0 and self.val(j) != "{":
                j -= 1
            self._bind_members(j + 1, i - 2, ":")

    def _bind_import(self, start: int, end: int):
        """`import a, {b as c} from` の a、b as c を登録する。"""
        j = start
        while j < end:
            if self.val(j) == "{":
                close = j
                while close < end and self.val(close) != "}":
                    close += 1
                self._bind_members(j + 1, close, "as")
                j = close
            elif self.kind(j) == "id" and self.val(j) not in ("as", "from"):
                self.harness_names.add(self.tokens[j].value)
            j += 1

    def _bind_members(self, start: int, end: int, rename: str):
        j = start
        while j < end:
            if self.kind(j) == "id":
                api, line = self.tokens[j].value, self.tokens[j].line
                name = api
                if self.val(j + 1) == rename and self.kind(j + 2) == "id":
                    name = self.tokens[j + 2].value
                    j += 2
                if api == "default":
                    self.harness_names.add(name)
                elif api not in HARNESS_API:
                    self.add(line, f"harness.{api} はハーネスの公開APIではない", "harness")
                else:
                    self.api_names[name] = api
            j += 1

    def _harness_member(self, i: int):
        """ハーネスを指す式の直後(i)を検査する。"""
        if self.val(i) != ".":
            if self.val(i) == "[":
                self.add(self.tokens[i].line, "ハーネスは harness.<API> の形で使う", "harness")
            return
        if self.kind(i + 1) != "id":
            return
        api, line = self.tokens[i + 1].value, self.tokens[i + 1].line
        if api not in HARNESS_API:
            self.add(line, f"harness.{api} はハーネスの公開APIではない", "harness")
        elif self.val(i + 2) == "=":
            self.add(line, "ハーネスを書き換えている", "harness")
        elif self.val(i + 2) == "(":
            self._api_called(api)

    def _api_called(self, api: str):
        if api == "payload":
            self.payload_called = True
        elif api == "target":
            self.target_used = True

    # --- 識別子 ---

    def _identifier(self, i: int, t: Token, handled: set[int]):
        name, before, after = t.value, self.val(i - 1), self.val(i + 1)
        if any(m in name for m in CANARY_MARKERS):
            self.add(t.line, f"オラクルの観測先 {name} を PoC が直接参照している", "canary")
        if name == "require" and i not in handled:
            if not (after == "." and self.val(i + 2) == "main" and self.val(i + 3) != "."):
                self.add(t.line, "require は定数のモジュール名で直接呼ぶ")
            return
        if name == "constructor" and (before == "." or after == ":"):
            self.add(t.line, "constructor の参照は使えない(Function に到達できる)")
            return
        if before == ".":
            return
        if after == ":" and before in ("{", ","):
            return      # オブジェクトのキー
        if name == "import" and i not in handled:
            self.add(t.line, "import() は定数のモジュール名で呼ぶ")
        elif name in FORBIDDEN_GLOBALS:
            self.add(t.line, f"{name} は使えない(対象コードを呼んだ先で使われるのはよい)")
        elif name == "process":
            if after != "." or self.val(i + 2) not in ALLOWED_PROCESS:
                self.add(t.line, f"process は {', '.join(sorted(ALLOWED_PROCESS))} だけ使える")
        elif name == "module":
            if after == "[" or (after == "." and self.val(i + 2) != "exports"):
                self.add(t.line, "module は module.exports だけ使える")
        elif name in self.harness_names:
            self._harness_member(i + 1)
            self._check_rebind(i, t)
        elif name in self.api_names:
            if after == "(" and before != "function":
                self._api_called(self.api_names[name])
            self._check_rebind(i, t)

    def _check_rebind(self, i: int, t: Token):
        if self.val(i - 1) in ("function", "class"):
            self.add(t.line, f"{t.value} を別のもので上書きしている", "harness")
        elif self.val(i + 1) == "=":
            j = i + 3 if self.val(i + 2) == "await" else i + 2
            spec = self.tokens[j + 2] if self.kind(j + 2) == "str" else None
            if (self.val(j) not in ("require", "import") or spec is None
                    or _normalize(spec.value) not in HARNESS_MODULES):
                self.add(t.line, f"{t.value} を別のもので上書きしている", "harness")

    # --- 文字列 ---

    def _strings(self):
        i = 0
        while i < len(self.tokens):
            t = self.tokens[i]
            if t.kind not in ("str", "tpl"):
                i += 1
                continue
            text, start = t.value, i
            while t.kind == "str" and self.val(i + 1) == "+" and self.kind(i + 2) == "str":
                i += 2
                text += self.tokens[i].value
            self.found += canary_in_text(text, t.line, self.nonces)
            if text == "constructor" and self.val(start - 1) == "[":
                self.add(t.line, '["constructor"] は使えない(Function に到達できる)')
            i += 1


def check_javascript(source: str, targets: tuple[str, ...],
                     nonces: tuple[str, ...]) -> list[Violation]:
    tokens, found = tokenize(source)
    checker = _Checker(tokens, targets, nonces)
    found += checker.run() + nonce_in_source(source, nonces)
    if not checker.payload_called:
        found.append(missing_payload())
    if not checker.target_used:
        found.append(missing_target())
    return found
