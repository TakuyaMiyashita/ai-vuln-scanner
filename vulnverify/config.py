"""設定の統合。優先順位は コマンドライン > vulnverify.toml > 既定値。

設定ファイルの形:

    [scan]
    max_candidates = 10        # キーはオプション名の - を _ にしたもの
    classes = ["cmdi", "sqli"]

    [env]
    extra_allow = ["EXAMPLE_*"]  # 子プロセスに渡す環境変数名のパターン

知らないキーや型違いは、黙って無視せずエラーにする(上限の綴り間違いで
既定値のまま走るのを防ぐ)。
"""
from __future__ import annotations

import math
import tomllib
from pathlib import Path

from .errors import ConfigError

CONFIG_NAME = "vulnverify.toml"
CLASSES = ("cmdi", "sqli", "path", "codeinj", "ssrf", "deser")

DEFAULTS = {
    "lang": "auto",
    "classes": list(CLASSES),
    "max_candidates": 20,
    "max_llm_calls": 80,
    "budget_usd": 2.0,
    "max_calls_per_window": 75,
    "max_calls_per_week": 150,
    "isolation": "auto",
    "allow_weak_isolation": False,
    "llm": "claude-code",
    "model": "claude-sonnet-5-6",
    "poc_model": "claude-sonnet-5",
    "max_poc_attempts": 3,
    "effort": "medium",
    "cache_dir": ".vulnverify/cache",
    "cache_mode": "record",
    "format": "json",
    "no_verify": False,
    "include": [],
    "include_tests": False,
}

CHOICES = {
    "isolation": ("auto", "bwrap", "docker", "podman"),
    "llm": ("claude-code", "replay"),
    "cache_mode": ("record", "replay", "refresh"),
    "format": ("json", "sarif", "md"),
}

_COUNTS = ("max_candidates", "max_llm_calls", "max_calls_per_window", "max_calls_per_week",
           "max_poc_attempts")
_FLAGS = ("allow_weak_isolation", "no_verify", "include_tests")


def _is_str_list(value) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and v for v in value)


def _check(key: str, value):
    """値を検査して返す。コマンドラインと設定ファイルの両方に使う。"""
    if key in CHOICES:
        if value not in CHOICES[key]:
            raise ConfigError(f"{key}: {value!r} は使えない({' | '.join(CHOICES[key])})")
    elif key in _COUNTS:
        # PoC生成は1候補につき最低1回必要。0 だと試行が1度も回らない
        least = 1 if key == "max_poc_attempts" else 0
        if type(value) is not int or value < least:
            raise ConfigError(f"{key}: {least}以上の整数が必要({value!r})")
    elif key in _FLAGS:
        if type(value) is not bool:
            raise ConfigError(f"{key}: true/false が必要({value!r})")
    elif key == "budget_usd":
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ConfigError(f"{key}: 0以上の数が必要({value!r})")
        value = float(value)
    elif key == "classes":
        if not _is_str_list(value) or not value:
            raise ConfigError(f"{key}: 1つ以上のクラス名が必要({value!r})")
        unknown = sorted(set(value) - set(CLASSES))
        if unknown:
            raise ConfigError(f"{key}: 未知のクラス {', '.join(unknown)}({','.join(CLASSES)})")
        value = list(dict.fromkeys(value))
    elif key == "include":
        if not _is_str_list(value):
            raise ConfigError(f"{key}: 空でないパターン文字列の配列が必要({value!r})")
    elif not isinstance(value, str) or not value:
        raise ConfigError(f"{key}: 空でない文字列が必要({value!r})")
    return value


def load_file(path: Path) -> dict:
    """設定ファイルを読み、検査済みの {"scan": ..., "env": ...} を返す。"""
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise ConfigError(f"設定ファイルを読めない: {path}: {e.strerror}") from e
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ConfigError(f"設定ファイルの構文エラー: {path}: {e}") from e

    unknown = sorted(set(data) - {"scan", "env"})
    if unknown:
        raise ConfigError(f"{path}: 未知の項目 {', '.join(unknown)}")
    scan, env = data.get("scan", {}), data.get("env", {})
    if not isinstance(scan, dict) or not isinstance(env, dict):
        raise ConfigError(f"{path}: scan と env はテーブルで書く")
    unknown = [f"scan.{k}" for k in scan if k not in DEFAULTS]
    unknown += [f"env.{k}" for k in env if k != "extra_allow"]
    if unknown:
        raise ConfigError(f"{path}: 未知の項目 {', '.join(sorted(unknown))}")
    extra_allow = env.get("extra_allow", [])
    if not _is_str_list(extra_allow):
        raise ConfigError(f"{path}: env.extra_allow は文字列の配列で書く")
    try:
        scan = {k: _check(k, v) for k, v in scan.items()}
    except ConfigError as e:
        raise ConfigError(f"{path}: scan.{e}") from e
    return {"scan": scan, "env": {"extra_allow": extra_allow}}


def find_file(explicit: str | None, target: Path, cwd: Path) -> tuple[Path | None, str | None]:
    """使う設定ファイルと、利用者への注意書きを返す。

    スキャン対象は信頼しない。対象の中にある vulnverify.toml を自動で読むと、
    対象の側から上限や隔離の設定を緩められるので、--config での明示を求める。
    """
    if explicit is not None:
        return Path(explicit), None
    path = cwd / CONFIG_NAME
    if not path.is_file():
        return None, None
    if path.resolve().is_relative_to(target.resolve()):
        return None, (
            f"{path} はスキャン対象の中にあるので読まない。使う場合は --config で明示する"
        )
    return path, None


def cache_dir(cli: dict, file: dict | None, settings: dict,
              target: Path) -> tuple[Path | None, str | None]:
    """記録の置き場所と、利用者への注意書きを返す。

    設定ファイルと同じ理由で、対象の中にある既定の置き場所は使わない。偽の記録
    (「候補0件」の応答)を置かれると、LLM を呼ばずにそれを結果にしてしまう。
    """
    path = Path(settings["cache_dir"])
    explicit = cli.get("cache_dir") is not None or bool(file and "cache_dir" in file["scan"])
    if not explicit and path.resolve().is_relative_to(target.resolve()):
        return None, (
            f"記録の置き場所 {path} がスキャン対象の中にあるので、記録しない。"
            f"使う場合は --cache-dir で明示する"
        )
    return path, None


def merge(cli: dict, file: dict | None) -> dict:
    """cli は、指定されなかった項目を None とする辞書。"""
    settings = dict(DEFAULTS)
    if file:
        settings.update(file["scan"])
    for key in DEFAULTS:
        if cli.get(key) is not None:
            settings[key] = _check(key, cli[key])
    settings["env_extra_allow"] = file["env"]["extra_allow"] if file else []
    return settings
