"""LLM 呼び出しの上限、再要求、記録と再生。"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from . import schema as jsonschema
from .errors import LLMStop, ToolError
from .estimate import CLI_OVERHEAD_TOKENS, DETECT_OUT_TOKENS, PRICES, usd
from .llm import Response
from .units import tokens

_CACHE_FORMAT = 1
_STATUSES = ("ok", "refusal", "mismatch", "schema")

# fork / absorb で引き継ぐ値。検出段と PoC生成段で上限と使用量を合算するため
_COUNTERS = ("calls", "cache_hits", "cost_usd", "tokens_in", "tokens_out",
             "in_chars", "out_chars", "duration_ms")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Gateway:
    """backend が None のときは再生だけを行い、記録がなければ止まる。"""

    def __init__(self, backend, *, model: str, effort: str, system_prompt: str, schema: dict,
                 max_calls: int, budget_usd: float, cache_dir: Path | None, refresh: bool = False):
        self.backend = backend
        self.model, self.effort, self.system_prompt = model, effort, system_prompt
        self.schema, self.cli_schema = schema, jsonschema.for_cli(schema)
        self.max_calls, self.budget_usd = max_calls, budget_usd
        self.cache_dir, self.refresh = cache_dir, refresh
        self.calls = self.cache_hits = 0
        self.cost_usd = 0.0
        self.cost_estimated = False     # 応答に換算額がなく、文字数からの概算を足した
        self.tokens_in = self.tokens_out = self.in_chars = self.out_chars = 0
        self.duration_ms = 0
        self.models: set[str] = set()
        self.versions: set[str] = set()
        self.utilization: dict = {}
        # 見積もりに使う単価と出力トークン数。段ごとに差し替える
        self.price, self.out_tokens = PRICES.get(model), DETECT_OUT_TOKENS

    def fork(self, *, model: str, schema: dict, price=None, out_tokens=None) -> "Gateway":
        """別のモデル・スキーマで呼ぶ子を作る。上限と使用量は引き継ぐ。

        段をまたいで回数と換算額を合算するため。記録/再生のキャッシュキーには
        モデルとスキーマが入っているので、両段の記録が混ざることはない。
        """
        child = Gateway(self.backend, model=model, effort=self.effort,
                        system_prompt=self.system_prompt, schema=schema,
                        max_calls=self.max_calls, budget_usd=self.budget_usd,
                        cache_dir=self.cache_dir, refresh=self.refresh)
        for name in _COUNTERS:
            setattr(child, name, getattr(self, name))
        child.cost_estimated = self.cost_estimated
        child.models, child.versions = set(self.models), set(self.versions)
        child.utilization = self.utilization
        child.price = PRICES.get(model) if price is None else price
        child.out_tokens = self.out_tokens if out_tokens is None else out_tokens
        return child

    def absorb(self, child: "Gateway") -> None:
        """子の使用量を取り込む。子は親の値から数え始めているので代入する。"""
        for name in _COUNTERS:
            setattr(self, name, getattr(child, name))
        self.cost_estimated = self.cost_estimated or child.cost_estimated
        self.models |= child.models
        self.versions |= child.versions
        self.utilization = child.utilization or self.utilization

    def complete(self, prompt: str, check) -> Response:
        """check(data) は、スキーマでは表せない違反の一覧を返す関数。

        再要求するのは、要求したモデルが応答しなかったときと、形式が違ったときの
        1回ずつだけ。安全策による停止は内容で決まるので、送り直さない。
        """
        kind, text, retried = "first", prompt, set()
        while True:
            r = self._once(text, kind)
            if r.status == "mismatch" and "model_retry" not in retried:
                kind = "model_retry"
                retried.add(kind)
                continue
            if r.status in ("refusal", "mismatch"):
                return r
            if r.status == "ok":
                problems = jsonschema.errors(r.data, self.schema) or check(r.data)
                if not problems:
                    return r
            else:
                problems = r.detail.get("errors") or ["形式が違う"]
            if "schema_retry" in retried:
                return Response("schema", None, {"errors": problems[:5]}, r.meta)
            kind = "schema_retry"
            retried.add(kind)
            text = (f"{prompt}\n前回の出力は次の点でスキーマに適合しなかった。"
                    f"直して、もう一度JSONオブジェクトだけを返すこと: {'; '.join(problems[:5])}\n")

    def _once(self, prompt: str, kind: str) -> Response:
        path = self._cache_path(prompt, kind)
        if path and not self.refresh:
            cached = self._load(path)
            if cached:
                self.cache_hits += 1
                self._observe(cached)
                return cached
        if self.backend is None:
            raise LLMStop("E_REPLAY_MISS", (
                "記録にない呼び出しがある。対象のコード、モデル、--effort が記録したときと"
                "同じか確かめる"))

        expected = self._estimate(prompt)
        if self.calls >= self.max_calls:
            raise LLMStop("E_BUDGET", f"呼び出し回数の上限({self.max_calls}回)に達した",
                          resumable=True)
        if self.cost_usd + expected > self.budget_usd:
            raise LLMStop("E_BUDGET", f"API換算額の上限({self.budget_usd:g} USD)に達した",
                          resumable=True)
        self.calls += 1
        self.in_chars += len(prompt)
        r = self.backend.complete(prompt, model=self.model, schema=self.cli_schema)
        cost = r.meta.get("cost_usd")
        if cost is None:
            cost, self.cost_estimated = expected, True
        self.cost_usd += cost
        self.tokens_in += r.meta.get("tokens_in", 0)
        self.tokens_out += r.meta.get("tokens_out", 0)
        self.duration_ms += r.meta.get("duration_ms", 0)
        self.out_chars += len(json.dumps(r.data, ensure_ascii=False)) if r.data else 0
        self.utilization = r.meta.get("utilization") or self.utilization
        self._observe(r)
        if path:
            self._save(path, r, kind)
        return r

    def _observe(self, r: Response) -> None:
        self.models.update(m["canonical"] or name for name, m in r.meta.get("models", {}).items()
                           if m["out"])
        if r.meta.get("cli_version"):
            self.versions.add(r.meta["cli_version"])

    def _estimate(self, prompt: str) -> float:
        # 単価を持たないモデルは事前に見積もれない。呼び出し後の実績だけで判定する
        if self.price is None:
            return 0.0
        return usd(tokens(prompt) + CLI_OVERHEAD_TOKENS, self.out_tokens, self.price)

    def _cache_path(self, prompt: str, kind: str) -> Path | None:
        if self.cache_dir is None:
            return None
        key = _sha256(json.dumps([
            _CACHE_FORMAT, "claude-code", self.model, self.effort, _sha256(self.system_prompt),
            _sha256(json.dumps(self.schema, sort_keys=True)), kind, prompt]))
        return self.cache_dir / f"{key}.json"

    def _load(self, path: Path) -> Response | None:
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            raise ToolError(f"記録を読めない: {path}({type(e).__name__})。削除すれば取り直す") from e
        try:
            r = Response(entry["status"], entry["data"], entry["detail"], entry["meta"])
            valid = (r.status in _STATUSES and isinstance(r.detail, dict)
                     and all(isinstance(m["out"], int) for m in r.meta["models"].values()))
        except (KeyError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise ToolError(f"記録の形が違う: {path}。削除すれば取り直す")
        return r

    def _save(self, path: Path, r: Response, kind: str) -> None:
        """必要な項目だけを残す。CLI の生の出力には、ホームのパスやセッションの情報が入る。"""
        entry = {"status": r.status, "attempt": kind, "model_requested": self.model,
                 "effort": self.effort, "data": r.data, "detail": r.detail, "meta": r.meta}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # 途中で止まっても壊れた記録を残さない(作られるファイルは本人だけが読める)
            fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(entry, f, ensure_ascii=False, indent=1)
            os.replace(tmp, path)
        except OSError as e:
            raise ToolError(f"記録を書けない: {path.parent}: {e.strerror}") from e
