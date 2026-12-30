"""Claude Code CLI の起動と応答の検査。

利用者がログイン済みの claude を子プロセスとして起動する。守ること:

- 従量課金の経路を使わない。APIキー類が環境にあれば起動せず、超過利用が無効だと
  確認できない応答が1つでもあれば止める。
- モデルにツールを使わせない。解析対象のコードに指示が埋め込まれていても、
  ファイルの読み書きやコマンドの実行につながらないようにする。
- 要求したモデルの応答だけを使う。CLI は、安全策が応答を止めると別のモデルで
  答え直し、それを成功として返す。気づかずに使うと、どのモデルの結果か分からなくなる。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from .errors import ConfigError, LLMStop

DETECT_MODEL = "claude-sonnet-5-6"
POC_MODEL = "claude-sonnet-5"
MIN_CLI_VERSION = (2, 1, 358)       # 起動オプションと応答の形を確認した版

_FORBIDDEN_ENV = (
    "ANTHROPIC_*KEY*", "ANTHROPIC_*TOKEN*", "ANTHROPIC_*BASE_URL*",
    "CLAUDE_CODE_USE_*", "AWS_BEARER_TOKEN_BEDROCK",
)
_ALLOWED_ENV = frozenset({
    "PATH", "HOME", "LANG", "TMPDIR",
    "CLAUDE_CODE_OAUTH_TOKEN",      # claude setup-token で発行した本人のトークン
    # プロキシが必須の環境でこれらを落とすと、大きめのプロンプトだけが接続エラーになる
    "https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY",
    "NODE_USE_ENV_PROXY",
})

STRUCTURED_OUTPUT_TOOL = "StructuredOutput"     # --json-schema を実現する CLI 内部の仕組み
# 往復回数の上限。普段は2回(構造化出力を1回呼んで終わる)だが、長い PoC では3回と
# 4回の応答もあった【実測】。実測の最大に1回の余裕を足す。ツールの無効化と使用の
# 有無、応答したモデルは、往復回数によらず別に検査している
MAX_TURNS = 5
MAX_TURNS_FALLBACK = 6      # 別のモデルが答え直した応答
MAX_OTHER_MODEL_RATIO = 0.10

_NETWORK_ERROR = re.compile(
    r"EPROTO|ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|ENETUNREACH|"
    r"certificate|Connection error|Unable to connect", re.I)
_LOGIN_ERROR = re.compile(r"/login|not logged in|OAuth token (has )?expired", re.I)


def forbidden_env(environ) -> list[str]:
    """設定されていたら起動を拒否する環境変数の名前(値は扱わない)。"""
    return sorted(k for k, v in environ.items()
                  if v and any(fnmatchcase(k.upper(), p) for p in _FORBIDDEN_ENV))


def child_env(environ, extra_allow=()) -> dict[str, str]:
    """子プロセスに渡す環境。知らない変数は渡さない。"""
    found = forbidden_env(environ)
    if found:
        raise LLMStop("E_API_CREDENTIALS", (
            f"従量課金につながる環境変数が設定されているため起動しない: {', '.join(found)}。"
            f"unset してから実行する"))
    return {k: v for k, v in environ.items()
            if k in _ALLOWED_ENV or any(fnmatchcase(k, p) for p in extra_allow)}


def find_cli() -> str:
    path = shutil.which("claude")
    if path is None:
        # 公式インストーラーの置き場所。非対話シェルでは PATH に入っていないことがある
        path = shutil.which(str(Path.home() / ".local/bin/claude"))
    if path is None:
        raise LLMStop("E_CLI_NOT_FOUND", (
            "claude コマンドが見つからない。Claude Code をインストールし、"
            "自分のサブスクリプションでログインしてから実行する"))
    if not os.path.isabs(path):     # PATH に . があると、カレントディレクトリの偽物を拾う
        raise LLMStop("E_CLI_NOT_FOUND", f"claude が相対パスで見つかったため使わない: {path}")
    return path


def run_process(args: list[str], prompt: str, *, cwd: str, env: dict[str, str],
                timeout: float) -> tuple[int, str, str]:
    """実際に子プロセスを起動する唯一の場所。テストではここを差し替える。"""
    try:
        p = subprocess.run(args, input=prompt, capture_output=True, encoding="utf-8",
                           errors="replace", cwd=cwd, env=env, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise LLMStop("E_LLM_UNAVAILABLE", (
            f"claude が {timeout:g}秒以内に応答しなかった。"
            f"接続とプロキシの設定を vulnverify doctor で確かめる")) from e
    except OSError as e:
        raise LLMStop("E_CLI_NOT_FOUND", f"claude を起動できない: {e.strerror}") from e
    return p.returncode, p.stdout, p.stderr


@dataclass
class Response:
    """status は ok / refusal / mismatch / schema。ok 以外の data は使わない。"""
    status: str
    data: dict | None
    detail: dict = field(default_factory=dict)  # ok でない理由
    meta: dict = field(default_factory=dict)    # 使用量、モデル、CLI の版
    events: list[dict] = field(default_factory=list, repr=False)    # 記録には残さない


class ClaudeCLI:
    def __init__(self, *, effort: str, system_prompt: str, extra_allow=(), timeout: float = 180):
        self.env = child_env(os.environ, extra_allow)
        self.path = find_cli()
        self.effort = effort
        self.system_prompt = system_prompt
        self.timeout = timeout

    def version(self) -> str:
        with tempfile.TemporaryDirectory(prefix="vulnverify-") as cwd:
            code, out, _ = run_process([self.path, "--version"], "", cwd=cwd, env=self.env,
                                       timeout=30)
        m = re.match(r"\d+\.\d+\.\d+", out)
        if code != 0 or not m:
            raise LLMStop("E_CLI_VERSION", "claude --version から版を読み取れない")
        if tuple(map(int, m[0].split("."))) < MIN_CLI_VERSION:
            raise LLMStop("E_CLI_VERSION", (
                f"Claude Code {m[0]} は古い。{'.'.join(map(str, MIN_CLI_VERSION))} 以上に更新する"))
        return m[0]

    def args(self, model: str, schema: dict | None) -> list[str]:
        # エイリアスは指す先が変わるので、応答したモデルと照合できない
        if not re.fullmatch(r"claude-[a-z0-9.-]+", model):
            raise ConfigError(f"model: 完全なモデル名が必要({model!r}。例: {DETECT_MODEL})")
        args = [
            self.path, "-p",
            "--output-format", "stream-json", "--verbose",
            "--model", model,
            "--effort", self.effort,
            "--system-prompt", self.system_prompt,
            "--tools", "",
            "--strict-mcp-config",
            "--setting-sources", "",
            "--no-session-persistence",
        ]
        if schema is not None:
            args += ["--json-schema", json.dumps(schema, ensure_ascii=False)]
        return args

    def raw(self, prompt: str, *, model: str, schema: dict | None,
            prepare=None) -> tuple[int, list[dict], str]:
        """空の一時ディレクトリで起動する。prepare は、そこに検査用のファイルを置く関数。"""
        args = self.args(model, schema)
        with tempfile.TemporaryDirectory(prefix="vulnverify-") as cwd:
            if prepare:
                prepare(Path(cwd))
            code, out, err = run_process(args, prompt, cwd=cwd, env=self.env,
                                         timeout=self.timeout)
        events = []
        for line in out.split("\n"):
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict):
                events.append(event)
        return code, events, err

    def complete(self, prompt: str, *, model: str, schema: dict, prepare=None) -> Response:
        code, events, err = self.raw(prompt, model=model, schema=schema, prepare=prepare)
        return inspect(code, events, err, model)


def _dicts(value) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _count(value) -> int:
    return value if type(value) is int else 0


def _check_overage(events: list[dict]) -> dict:
    """超過利用は、枠を超えた分を従量で払う仕組み。無効と確認できなければ止める。"""
    infos = [e.get("rate_limit_info") for e in events if e.get("type") == "rate_limit_event"]
    if not infos or not all(isinstance(i, dict) for i in infos):
        raise LLMStop("E_OVERAGE", "超過利用の状態が応答に含まれず、無効だと確認できない")
    for info in infos:
        if info.get("isUsingOverage") is not False or info.get("overageStatus") != "rejected":
            raise LLMStop("E_OVERAGE", (
                "超過利用(枠を超えた分の従量課金)が有効、または無効だと確認できない。"
                "Claude の設定で無効にしてから実行する"))
    windows = infos[-1].get("unifiedWindows")
    return {k: v.get("utilization") for k, v in windows.items() if isinstance(v, dict)} \
        if isinstance(windows, dict) else {}


def _check_isolation(events: list[dict], result: dict) -> str | None:
    init = next((e for e in events
                 if e.get("type") == "system" and e.get("subtype") == "init"), None)
    if init is None:
        raise LLMStop("E_LLM_UNSAFE", "起動時の状態が応答に含まれず、ツールの無効化を確認できない")
    if init.get("apiKeySource") not in ("none", "oauth"):
        raise LLMStop("E_API_CREDENTIALS", "サブスクリプション以外の認証で動いている疑いがある")
    if init.get("tools") not in ([], [STRUCTURED_OUTPUT_TOOL]) or init.get("mcp_servers") != []:
        raise LLMStop("E_LLM_UNSAFE", "無効にしたはずのツールまたは MCP サーバーが有効になっている")
    for e in events:
        message = e.get("message")
        if e.get("type") != "assistant" or not isinstance(message, dict):
            continue
        for block in _dicts(message.get("content")):
            if (str(block.get("type", "")).endswith("tool_use")
                    and block.get("name") != STRUCTURED_OUTPUT_TOOL):
                raise LLMStop("E_LLM_UNSAFE", "ツールの使用が記録された")
    if result.get("permission_denials") != []:
        raise LLMStop("E_LLM_UNSAFE", "ツールの使用を試みた記録がある")
    version = init.get("claude_code_version")
    return version if isinstance(version, str) else None


def _refusal(events: list[dict], result: dict, usage: dict[str, dict], model: str) -> dict | None:
    """安全策による停止を、独立した3つの印で調べる。どれか1つでもあれば該当とする。"""
    signals = []
    if result.get("safety_stops"):
        signals.append("safety_stops")
    event = next((e for e in events if e.get("subtype") == "model_refusal_fallback"), None)
    if event:
        signals.append("model_refusal_fallback")
    out = {name: _count(u.get("outputTokens")) for name, u in usage.items()}
    if model in out and out[model] == 0 and sum(out.values()) > 0:
        signals.append("model_usage")
    if not signals:
        return None
    return {
        "signals": signals,
        "category": event.get("api_refusal_category") if event else None,
        "original_model": event.get("original_model") if event else model,
        "fallback_model": event.get("fallback_model") if event else
        next((name for name, n in out.items() if n and name != model), None),
    }


def inspect(code: int, events: list[dict], stderr: str, model: str) -> Response:
    """応答を検査する。続行してはいけない状態なら LLMStop。"""
    result = next((e for e in reversed(events) if e.get("type") == "result"), None)
    if result is None or (result.get("is_error") and not result.get("modelUsage")):
        text = f"{stderr}\n{(result or {}).get('result') or ''}"
        if _LOGIN_ERROR.search(text):
            raise LLMStop("E_NOT_LOGGED_IN",
                          "Claude Code にログインしていない。claude を起動してログインする")
        if _NETWORK_ERROR.search(text):
            raise LLMStop("E_NETWORK", (
                "Claude Code が接続できない。プロキシが必要な環境では、足りない環境変数の名前を "
                "vulnverify.toml の env.extra_allow に書く"))
        # 応答を得る前に失敗すると、超過利用の状態も出ない。設定の問題と取り違えない
        if result is None or not any(e.get("type") == "rate_limit_event" for e in events):
            raise LLMStop("E_LLM_UNAVAILABLE", (
                f"claude が応答を得られずに終わった(終了コード {code})。"
                f"利用上限の可能性がある"), resumable=True)

    utilization = _check_overage(events)
    version = _check_isolation(events, result)

    limited = any(e["rate_limit_info"].get("status") == "rejected"
                  for e in events if e.get("type") == "rate_limit_event")
    if limited:
        raise LLMStop("E_LLM_UNAVAILABLE", "サブスクリプションの利用上限に達した",
                      resumable=True)

    raw_usage = result.get("modelUsage")
    usage = {k: v for k, v in raw_usage.items() if isinstance(v, dict)} \
        if isinstance(raw_usage, dict) else {}
    cost = result.get("total_cost_usd")
    meta = {
        "cli_version": version,
        "models": {k: {"canonical": v.get("canonicalModel"), "out": _count(v.get("outputTokens"))}
                   for k, v in usage.items()},
        "tokens_in": sum(_count(v.get(k)) for v in usage.values() for k in
                         ("inputTokens", "cacheCreationInputTokens", "cacheReadInputTokens")),
        "tokens_out": sum(_count(v.get("outputTokens")) for v in usage.values()),
        "cost_usd": float(cost) if type(cost) in (int, float) else None,
        "num_turns": result.get("num_turns"),
        "duration_ms": _count(result.get("duration_ms")),
        "utilization": utilization,
        "unrecognized_model": "unrecognized_model" in stderr,
    }

    refusal = _refusal(events, result, usage, model)
    turns = result.get("num_turns")
    if type(turns) is not int or turns > (MAX_TURNS_FALLBACK if refusal else MAX_TURNS):
        raise LLMStop("E_LLM_UNSAFE", (
            f"内部の往復回数が想定と違う({turns!r})。CLI の挙動が変わった可能性があるので、"
            f"vulnverify doctor で確かめる"))
    if refusal:
        return Response("refusal", None, refusal, meta, events)

    if "structured_output" in str(result.get("subtype")):
        return Response("schema", None, {"errors": ["構造化出力を作れなかった"]}, meta, events)
    if result.get("is_error") is not False or code != 0:
        raise LLMStop("E_LLM_UNAVAILABLE", (
            f"claude がエラーを返した(終了コード {code}、{result.get('subtype')})。"
            f"利用上限の可能性がある"), resumable=True)

    total = meta["tokens_out"]
    if not total:
        raise LLMStop("E_LLM_UNSAFE", "応答したモデルを確認できない")
    main = max(usage, key=lambda k: _count(usage[k].get("outputTokens")))
    observed = usage[main].get("canonicalModel")
    if observed != model:
        return Response("mismatch", None, {"observed_model": observed}, meta, events)
    if (total - _count(usage[main].get("outputTokens"))) / total > MAX_OTHER_MODEL_RATIO:
        raise LLMStop("E_LLM_UNSAFE", "要求していないモデルが応答の一部を書いている")

    data = result.get("structured_output")
    if not isinstance(data, dict):
        raise LLMStop("E_LLM_UNSAFE", "スキーマを指定したのに構造化出力がない")
    return Response("ok", data, {}, meta, events)
