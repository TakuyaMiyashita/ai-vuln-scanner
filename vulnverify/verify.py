"""検証段。候補ごとに PoC を起草させ、隔離の中で実行し、3値で判定する。

判定は設計の決定表を上から評価するだけの純粋な関数(verdict)で、LLM は使わない。
迷ったら判定不能に倒す。NOT_REPRODUCED は「この入力形状とこの変種では再現しな
かった」という意味で、脆弱性がないことの証明ではない。
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import payloads, sandbox
from . import schema as jsonschema
from .errors import LLMStop
from .estimate import POC_OUT_TOKENS, POC_PRICE
from .lint import lint_poc
from .payloads import KIND_OF_CLASS, redact

_PROMPTS = Path(__file__).parent / "prompts"
TEMPLATE = (_PROMPTS / "poc.md").read_text(encoding="utf-8")
TEMPLATE_SHA256 = hashlib.sha256(TEMPLATE.encode()).hexdigest()
SCHEMA_NAME = "poc.schema.json"

ADAPTERS = {"python": "python", "javascript": "javascript", "typescript": "javascript"}
RUN_TIMEOUT = 20.0              # 1回の実行
CANDIDATE_TIMEOUT = 120.0       # 1候補の合計
MAX_PROMPT_LINES = 500          # プロンプトに載せる対象ソースの行数
_RECORD_CHARS = 1_200           # 記録に残す標準出力・標準エラーの末尾

# 再生成しても直らない理由では、もう一度 LLM を呼ばない
REGENERATE = frozenset({"E_POC_SYNTAX", "E_POC_LINT", "E_TARGET_NOT_INVOKED",
                        "E_CONTROL_FAILED"})
REGENERATE_ONCE = "E_SINK_NOT_REACHED"

_NO_PROC = re.compile(r"(?:FileNotFoundError|No such file or directory|ENOENT)[^\n]{0,120}/proc/"
                      r"|/proc/[^\n]{0,120}(?:No such file or directory|ENOENT)")
_PY_MISSING = re.compile(r"ModuleNotFoundError: No module named '([^']+)'")
_JS_MISSING = re.compile(r"Cannot find (?:module|package) '([^']+)'")

_REACHABILITY = {
    "function_call": "internal_call", "cli_argv": "internal_call",
    "wsgi_request": "external_entry", "asgi_request": "external_entry",
    "express_request": "external_entry", "http_handler": "external_entry",
}

DISCLAIMER = {
    "REPRODUCED": ("隔離環境のこの呼び出し経路で再現した。実運用で外部から到達できるか"
                   "(認証の前段、ネットワーク構成など)は保証しない"),
    "NOT_REPRODUCED": ("この入力形状と試した全ペイロード変種では再現しなかった。"
                       "脆弱性がないことの証明ではない"),
    "INCONCLUSIVE": "判定できなかった。脆弱性がないことも、あることも示さない",
    "SKIPPED": "上限に達したため検証していない",
    "UNVERIFIED": "実行による検証をしていない。脆弱性とは限らない",
}


@dataclass
class Evidence:
    """判定に使う観測。決定表はこれだけを見る。"""
    isolation: bool = True
    class_supported: bool = True
    adapter: bool = True
    within_budget: bool = True
    self_test_ok: bool = True
    no_proc: bool = False
    env_deps: bool = False
    poc_syntax: bool = True
    lint_ok: bool = True
    target_invoked: bool = True
    control_ok: bool = True
    control_oracle: bool = False
    control_sink_reached: bool = False   # Run C で良性入力がシンクに届いた
    neutral_oracle: bool = False
    neutral_sink_payload: bool = False   # Run N でペイロードがシンクに届いた
    hooks: bool = True              # この言語×クラスでシンクのフックがあるか
    resource: bool = False
    fired: bool = False
    existence_only: bool = False    # 分かったのは、ルートの外のファイルの有無だけ
    env_gap: bool = False           # 対象が前提とするディレクトリやテーブルが無い
    repeat_agreed: bool = True
    all_variants_ran: bool = True


def verdict(e: Evidence) -> tuple[str, str | None, str | None]:
    """(判定, 理由コード, 証拠レベル)。設計の決定表を上から評価する。"""
    bad = ("INCONCLUSIVE",)
    if not e.isolation:
        return (*bad, "E_ISOLATION_UNAVAILABLE", None)
    if not e.adapter:
        return (*bad, "E_NO_ADAPTER", None)
    if not e.class_supported:
        return (*bad, "E_CLASS_UNVERIFIABLE", None)
    if not e.within_budget:
        return (*bad, "E_BUDGET", None)
    if not e.self_test_ok:
        return (*bad, "E_ORACLE_SELFTEST", None)
    # 環境が足りない分は PoC を直しても変わらないので、PoC 起因の判定より先に見る
    if e.no_proc:
        return (*bad, "E_SANDBOX_NO_PROC", None)
    if e.env_deps:
        return (*bad, "E_ENV_DEPS", None)
    if not e.poc_syntax:
        return (*bad, "E_POC_SYNTAX", None)
    if not e.lint_ok:
        return (*bad, "E_POC_LINT", None)
    if not e.target_invoked:
        return (*bad, "E_TARGET_NOT_INVOKED", None)
    if not e.control_ok:
        return (*bad, "E_CONTROL_FAILED", None)
    if e.control_oracle:
        return (*bad, "E_CONTROL_FIRED", None)
    if e.neutral_oracle:
        return (*bad, "E_ORACLE_WITHOUT_SINK", None)
    if e.resource:
        return (*bad, "E_RESOURCE", None)
    if not e.repeat_agreed:
        return (*bad, "E_FLAKY", None)
    if e.fired:
        # Run N でペイロードのシンク到達を記録できていれば strong、フックなしなら medium
        strong = e.hooks and e.neutral_sink_payload and not e.existence_only
        return "REPRODUCED", None, "strong" if strong else "medium"
    if e.env_gap:
        # 対象が動く前提が欠けていた。測れていないものを「再現しなかった」と読ませない
        return (*bad, "E_ENV_DATA", None)
    reached = e.control_sink_reached if e.hooks else True
    if e.all_variants_ran and reached:
        return "NOT_REPRODUCED", None, "strong" if e.hooks else "medium"
    return (*bad, "E_SINK_NOT_REACHED", None)


# --- プロンプト ---

_FIXTURE_DOC = {
    "sqli": ("SQLite 接続。対象が接続を引数などで受け取る場合に渡す。"
             "対象が自分で sqlite3 に接続する場合は使わず、そのまま呼ぶ"),
    "path": ("想定ルートになるディレクトリのパス。対象がルートを引数などで受け取る場合に渡す。"
             "対象が自分でディレクトリを決める場合は使わず、そのまま呼ぶ"),
    "ssrf": "ハーネスが立てた待ち受けのベースURL",
    "cmdi": "このクラスでは None を返す。使わなくてよい",
    "codeinj": "このクラスでは None を返す。使わなくてよい",
    "deser": ("このクラスでは None を返す。payload() が復元対象の生のバイト列を返す。対象が "
              "base64 などを解いてから復元するなら、同じ符号化を PoC で掛けて渡す"),
}
# 理由コードだけでは直し方が伝わらないもの。再生成のプロンプトに添える
_FEEDBACK_HINT = {
    "E_TARGET_NOT_INVOKED": (
        "harness.invoke の記録が無い。対象を動かす呼び出しは、テストクライアントなどを"
        "経由する場合も harness.invoke(client.post, ...) の形にする。"),
    "E_SINK_NOT_REACHED": (
        "良性入力がシンクに届いていない。入力の渡し方(引数の名前と場所)と、対象がシンクの"
        "手前で解く符号化(base64 など)を PoC で掛けているかを見直す。"),
}
_FORBIDDEN_DOC = {
    "python": {
        "cmdi": "`os.system` / `os.popen` / `subprocess`",
        "codeinj": "`eval` / `exec` / `compile`",
        "deser": "`pickle` / `marshal` / `yaml`、`__reduce__` の定義",
        "path": "`open` / `pathlib` での読み書き",
        "sqli": "`sqlite3` の直接利用",
        "ssrf": "`socket` / `urllib` / `http` での接続",
    },
    "javascript": {
        "cmdi": "`child_process`",
        "codeinj": "`eval` / `new Function`",
        "path": "`fs` での読み書き",
        "ssrf": "`http` / `https` / `net` / `fetch`",
    },
}
_IMPORT_HINT = {
    "python": ("- ハーネスは `import harness` で取り込みます。\n"
               "- 対象は通常の `import` で読み込めます(作業ディレクトリに置かれます)。\n"
               "- 非同期の関数は `harness.invoke` に渡せば自動で await されます。"),
    "javascript": ("- ハーネスは `import harness from \"./harness.mjs\";` で取り込みます。\n"
                   "- 対象は `import ... from \"./target/<相対パス>\";` で読み込みます。\n"
                   "- ESM として実行されるので、トップレベルの `await` が使えます。"
                   "`harness.invoke` の結果は `await` してください。\n"
                   "- `harness.target()` も Promise を返すので `await` が要ります。"),
}


def render(item: dict, unit, kind: str, adapter: str, import_name: str | None,
           feedback: str = "") -> str:
    candidate = item["candidate"]
    lines = unit.lines[unit.start - 1:unit.end]
    cut = len(lines) > MAX_PROMPT_LINES
    numbered = "\n".join(f"{unit.start + i}: {line}"
                         for i, line in enumerate(lines[:MAX_PROMPT_LINES]))
    values = {
        "candidate_id": json.dumps(item["id"], ensure_ascii=False),
        "vuln_class": candidate["vuln_class"],
        "cwe": candidate["cwe"],
        "language": item["language"],
        "file": candidate["sink"]["file"],
        "import_name": "" if import_name is None else f"(読み込み名: `{import_name}`)",
        "candidate": json.dumps(candidate, ensure_ascii=False, indent=1),
        "source": numbered,
        "truncated": f"。長いので先頭{MAX_PROMPT_LINES}行だけを載せている" if cut else "",
        "fixture_doc": _FIXTURE_DOC[kind],
        "forbidden": _FORBIDDEN_DOC[adapter].get(kind, "シンクの直接呼び出し"),
        "import_hint": _IMPORT_HINT[adapter],
        "print_call": "`print`" if adapter == "python" else "`console.log`",
        "feedback": feedback,
    }
    # 1回の走査で置き換える。ソースの中に {{file}} などがあっても展開しない
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], TEMPLATE)


def feedback_text(reason: str, violations, stderr: str) -> str:
    """再生成に渡す理由。ノンスと秘密値は伏せた後の文字列を受け取る。"""
    parts = [f"\n前回の試行は {reason} で失敗した。原因を直して書き直すこと。"]
    if reason in _FEEDBACK_HINT:
        parts.append(_FEEDBACK_HINT[reason])
    if violations:
        parts.append("PoC Lint の違反:\n" + "\n".join(
            f"- {v.rule} ({v.line}行目): {v.message}" for v in violations[:10]))
    if stderr.strip():
        parts.append("実行時の標準エラー(末尾):\n----- BEGIN STDERR -----\n"
                     f"{stderr.strip()}\n----- END STDERR -----")
    return "\n".join(parts) + "\n"


# --- 作業ディレクトリ ---

def import_name(rel: str) -> str:
    """src/app.py -> src.app、pkg/__init__.py -> pkg。"""
    path = Path(rel)
    if path.name == "__init__.py":
        path = path.parent
    else:
        path = path.with_suffix("")
    return ".".join(path.parts)


def _runtime_files(adapter: str) -> list[str]:
    return ["harness.py", "runner.py"] if adapter == "python" \
        else ["harness.mjs", "runner.mjs"]


def build_template(base: Path, inv, adapter: str, secret: str) -> Path:
    """実行ごとにコピーする元。対象ファイル、ハーネス、フィクスチャを置く。"""
    template = base / "template"
    target = template / "target"
    target.mkdir(parents=True)
    for f in inv.files:
        dest = target / f.rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(f.path, dest)
    # 依存パッケージはコピーしない。ルートの package.json だけは解決に要る
    package = inv.root / "package.json"
    if package.is_file():
        shutil.copy(package, target / "package.json")

    sandbox.copy_runtime(template, _runtime_files(adapter))
    (template / "canary").mkdir()
    root = template / "fixture" / "root"
    root.mkdir(parents=True)
    (root / payloads.BENIGN_FILE_NAME).write_text("benign\n", encoding="utf-8")
    # 秘密ファイルは想定ルートの外(1つ上)に置く
    (template / "fixture" / payloads.SECRET_FILE_NAME).write_text(secret, encoding="utf-8")
    (template / payloads.BENIGN_FILE_NAME).write_text("benign\n", encoding="utf-8")
    return template


# --- 実行 ---

def invoke_errors(data: dict) -> list[str]:
    """harness.invoke が記録した例外。PoC が握り潰しても記録には残る。"""
    return [str(i.get("error")) for i in (data.get("invokes") or [])
            if isinstance(i, dict) and i.get("error")]


@dataclass
class RunObservation:
    kind: str                       # S / C / N / X / A(不在対照)
    variant: str | None
    result: sandbox.RunResult
    data: dict = field(default_factory=dict)        # result.json
    oracle: bool = False
    observed: str | None = None     # path で何を観測したか。content / modified / existence
    canary_match: str | None = None
    canary_rest: str = ""

    def visible(self) -> str:
        """呼び出し側から見える結果。オブジェクトのアドレスは実行ごとに変わるので除く。"""
        invokes = [(i.get("result"), i.get("error")) for i in self.data.get("invokes") or []]
        return re.sub(r"0x[0-9a-fA-F]+", "0x", f"{self.result.stdout}\n{invokes}")

    def summary(self, hide) -> dict:
        r, data = self.result, self.data
        # runner が記録した例外も、対象が入力をそのまま載せてくることがあるので伏せる
        error = data.get("error")
        if isinstance(error, dict):
            error = {**error, "message": hide(str(error.get("message", "")))}
        return {
            "run": self.kind,
            "variant": self.variant,
            "exit": r.exit,
            "signal": r.signal,
            "timed_out": r.timed_out,
            "duration_s": r.duration_s,
            "oracle": self.oracle,
            "observed": self.observed,
            "secret_hits": sorted(set(data.get("secret_hits") or [])),
            "env_gaps": [hide(str(x)) for x in (data.get("env_gaps") or [])[:5]],
            "canary_match": self.canary_match,
            "canary_rest": hide(self.canary_rest),
            "sink_reached": bool(data.get("sink_reached")),
            "payload_used": bool(data.get("payload_used")),
            "invokes": len(data.get("invokes") or []),
            "invoke_errors": [hide(x) for x in invoke_errors(data)[:5]],
            "target_loaded": data.get("target_loaded"),
            "listener": (data.get("listener") or {}).get("hits"),
            "error": error,
            "stdout_tail": hide(r.stdout[-_RECORD_CHARS:]),
            "stderr_tail": hide(r.stderr[-_RECORD_CHARS:]),
        }


class Runner:
    """1候補分の隔離実行。ノンスと秘密値を持ち、PoC には渡さない。"""

    def __init__(self, isolation, template: Path, base: Path, kind: str, adapter: str,
                 nonce, secret: str | None):
        self.isolation, self.template, self.base = isolation, template, base
        self.kind, self.adapter = kind, adapter
        self.nonce, self.secret = nonce, secret
        self.seq = 0
        self.poc_source: str | None = None      # 試行ごとに差し替える
        self.hidden = payloads.secrets_of(nonce, secret)

    def hide(self, text: str) -> str:
        return redact(text, self.hidden)

    def execute(self, run_kind: str, *, payload: str = "", variant: str | None = None,
                timeout: float = RUN_TIMEOUT) -> RunObservation:
        """実行ごとに作業ディレクトリを作り直す(カナリアを持ち越さないため)。"""
        self.seq += 1
        work = self.base / f"run{self.seq:03}"
        shutil.copytree(self.template, work)
        binds = {}
        if self.kind == "path":
            outside = self.base / f"run{self.seq:03}-outside"
            outside.mkdir()
            (outside / payloads.SECRET_FILE_NAME).write_text(self.secret, encoding="utf-8")
            binds[payloads.OUTSIDE_DIR] = outside
        result_name = f".vv-result-{payloads.token()}.json"
        config = {
            "kind": self.kind,
            "run_kind": run_kind,
            "variant": variant,
            "payload": payload,
            "benign": payloads.benign(self.kind),
            "nonce_parts": list(self.nonce.parts),
            "secret": self.secret,
            "canary_dir": "/work/canary",
            "fixture_dir": "/work/fixture",
            "secret_file": f"/work/fixture/{payloads.SECRET_FILE_NAME}",
            "secret_files": [f"/work/fixture/{payloads.SECRET_FILE_NAME}",
                             f"{payloads.OUTSIDE_DIR}/{payloads.SECRET_FILE_NAME}"],
            "result_path": f"/work/{result_name}",
            "target_root": "/work/target",
            "target_specifier": "/work/target",
        }
        poc_name = "poc.py" if self.adapter == "python" else "poc.mjs"
        if run_kind != "S" and self.poc_source is not None:
            (work / poc_name).write_text(self.poc_source, encoding="utf-8")
            config["poc_path"] = f"/work/{poc_name}"
        config_name = f".vv-config-{payloads.token()}.json"
        (work / config_name).write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")

        if self.adapter == "python":
            argv = ["python3", "-I", "-X", "faulthandler", "runner.py", f"/work/{config_name}"]
        else:
            argv = ["node", "runner.mjs", f"/work/{config_name}"]
        result = sandbox.run(self.isolation, work, argv, timeout=timeout,
                             env_extra={"CANARY_DIR": "/work/canary"}, binds=binds)
        obs = RunObservation(run_kind, variant, result)
        obs.data = self._result_json(work / result_name)
        self._oracle(obs, work)
        if self.kind == "path":
            files = [work / "fixture" / payloads.SECRET_FILE_NAME,
                     *(host / payloads.SECRET_FILE_NAME for host in binds.values())]
            self._path_oracle(obs, files)
        return obs

    def _path_oracle(self, obs: RunObservation, files: list[Path]) -> None:
        """内容が出力に出ない書き込み型は、秘密ファイルが変わったことをホスト側で見る。

        PoC が自分で書き換えた場合を数えないよう、対象が触れた記録も要る。
        """
        if obs.oracle:
            obs.observed = "content"
        elif obs.data.get("secret_hits") and any(self._changed(f) for f in files):
            obs.oracle, obs.observed = True, "modified"

    def _changed(self, path: Path) -> bool:
        # リンクや FIFO に置き換えられていても、辿ったり待ったりしない
        try:
            return (path.is_symlink() or not path.is_file()
                    or path.read_bytes() != self.secret.encode())
        except OSError:
            return True     # 消された、または別のものに置き換えられた

    @staticmethod
    def _result_json(path: Path) -> dict:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # PoC が異常終了して書けなかった場合。判定側で E_TARGET_NOT_INVOKED 等に倒れる
            return {}

    def _oracle(self, obs: RunObservation, work: Path) -> None:
        oracle = payloads.ORACLE[self.kind]
        if oracle == "canary":
            try:
                content = (work / "canary" / payloads.CANARY_NAME).read_text(
                    encoding="utf-8", errors="replace")
            except OSError:
                return
            obs.canary_match, obs.canary_rest = payloads.match_canary(content, self.nonce)
            obs.oracle = obs.canary_match is not None
        elif oracle == "secret":
            returns = " ".join(str(i.get("result") or "")
                               for i in obs.data.get("invokes") or [])
            obs.oracle = payloads.found_secret(
                self.secret, obs.result.stdout, obs.result.stderr, returns)
        else:
            hits = (obs.data.get("listener") or {}).get("hits") or {}
            obs.oracle = bool(hits.get("attack"))


def env_problem(stderr: str, own_modules: set[str]) -> str | None:
    """環境が足りないことの痕跡。対象モジュール自身が無い場合は PoC 起因として扱う。"""
    if _NO_PROC.search(stderr):
        return "no_proc"
    for pattern in (_PY_MISSING, _JS_MISSING):
        for name in pattern.findall(stderr):
            root = re.split(r"[./]", name)[0]
            if root not in own_modules and root not in ("harness", "vulnverify_harness"):
                return "deps"
    return None


# --- 候補ごとの検証 ---

@dataclass
class VerifyResult:
    items: list[dict] = field(default_factory=list)      # findings と同じ並び
    stopped: LLMStop | None = None
    isolation_reason: str = ""


def _record(status: str, reason: str | None, *, evidence=None, reachability="unknown",
            attempts=None, detail: str = "") -> dict:
    return {
        "status": status,
        "reason_code": reason,
        "evidence_level": evidence,
        "reachability": reachability,
        "attempts": attempts or [],
        "detail": detail,
        "disclaimer": DISCLAIMER[status],
    }


def _unsupported(e: Evidence, reachability: str, detail: str) -> dict:
    status, reason, evidence = verdict(e)
    return _record(status, reason, evidence=evidence, reachability=reachability, detail=detail)


def run(items: list[dict], units: dict, inv, gateway, settings: dict, isolation, progress,
        isolation_reason: str = "") -> VerifyResult:
    """候補を優先順位の順に検証する。items は detect の findings に id を足したもの。"""
    out = VerifyResult(isolation_reason=isolation_reason)
    own = {import_name(f.rel).split(".")[0] for f in inv.files} | {
        Path(f.rel).stem for f in inv.files}
    poc_gateway = gateway.fork(model=settings["poc_model"], schema=jsonschema.load(SCHEMA_NAME),
                               price=POC_PRICE, out_tokens=POC_OUT_TOKENS)
    secret = payloads.new_secret()

    with tempfile.TemporaryDirectory(prefix="vulnverify-work-") as base_dir:
        base = Path(base_dir)
        templates: dict[str, Path] = {}
        for n, item in enumerate(items, 1):
            reach = _REACHABILITY.get(
                item["candidate"]["repro_hint"]["entry_kind"], "unknown")
            if n > settings["max_candidates"]:
                out.items.append(_record("SKIPPED", "E_BUDGET", reachability=reach,
                                         detail="max_candidates を超えた"))
                continue
            if out.stopped is not None:
                out.items.append(_record(
                    "INCONCLUSIVE", out.stopped.code, reachability=reach,
                    detail="上限に達して途中で止めたため検証していない"))
                continue
            progress(f"[検証 {n}/{len(items)}] {item['id']} {item['candidate']['vuln_class']}")
            try:
                out.items.append(_verify_one(
                    item, units[item["unit"]], inv, poc_gateway, settings, isolation,
                    base / item["id"], templates, own, secret, reach))
            except LLMStop as e:
                out.stopped = e
                out.items.append(_record("INCONCLUSIVE", e.code, reachability=reach,
                                         detail=str(e)))
    gateway.absorb(poc_gateway)
    return out


def _verify_one(item, unit, inv, gateway, settings, isolation, base: Path, templates, own,
                secret, reach) -> dict:
    language = item["language"]
    adapter = ADAPTERS.get(language)
    kind = KIND_OF_CLASS.get(item["candidate"]["vuln_class"])
    if isolation is None:
        return _unsupported(Evidence(isolation=False), reach, "隔離が使えないので実行しない")
    if adapter is None:
        return _unsupported(Evidence(adapter=False), reach, f"{language} のアダプタがない")
    if adapter == "javascript" and isolation.node is None:
        return _unsupported(Evidence(adapter=False), reach,
                            "隔離の中で node が動かないので JavaScript は検証しない")
    if kind is None or kind not in payloads.SUPPORTED[adapter]:
        return _unsupported(Evidence(class_supported=False), reach,
                            f"{language} の {item['candidate']['vuln_class']} は検証できない")

    base.mkdir(parents=True)
    if adapter not in templates:
        templates[adapter] = build_template(base.parent / f"base-{adapter}", inv, adapter, secret)
    hooks = (adapter, kind) not in payloads.NO_HOOK
    nonce = payloads.new_nonce()
    runner = Runner(isolation, templates[adapter], base, kind, adapter, nonce,
                    secret if payloads.ORACLE[kind] == "secret" else None)
    deadline = time.monotonic() + CANDIDATE_TIMEOUT

    # Run S は PoC 生成より前。オラクルの観測経路が死んでいたら LLM を呼ばない
    self_test = runner.execute("S")
    if not (self_test.result.ok and self_test.oracle):
        return _record("INCONCLUSIVE", "E_ORACLE_SELFTEST",
                       reachability=reach,
                       attempts=[{"n": 0, "runs": {"S": self_test.summary(runner.hide)}}],
                       detail="オラクルの陽性対照に失敗した(ツール側の問題)")

    name = import_name(item["candidate"]["sink"]["file"]) if adapter == "python" else None
    targets = [import_name(f.rel) for f in inv.files] if adapter == "python" \
        else [f.rel for f in inv.files]
    attempts: list[dict] = []
    feedback = ""
    sink_retry_used = False
    final = None

    for n in range(1, settings["max_poc_attempts"] + 1):
        before = (gateway.calls, gateway.cost_usd)
        prompt = render(item, unit, kind, adapter, name, feedback)
        r = gateway.complete(prompt, lambda d: [] if d["candidate_id"] == item["id"]
                             else ["$.candidate_id: 指定した値と違う"])
        spent = {"llm_calls": gateway.calls - before[0],
                 "cost_equiv_usd": round(gateway.cost_usd - before[1], 6)}
        if r.status != "ok":
            # 拒否・モデル不一致・スキーマ不適合は、送り直しても同じなので再生成しない
            code = {"refusal": "E_LLM_REFUSAL", "mismatch": "E_LLM_MODEL_MISMATCH",
                    "schema": "E_LLM_SCHEMA"}[r.status]
            attempts.append({"n": n, "reason_code": code, "verdict": "INCONCLUSIVE",
                             "detail": json.dumps(r.detail, ensure_ascii=False), **spent})
            return _record("INCONCLUSIVE", code, reachability=reach, attempts=attempts,
                           detail="PoC を起草できなかった")

        runner.poc_source = r.data["poc_source"]
        attempt, e, extra = _attempt(runner, targets, kind, adapter, hooks, own, deadline)
        status, reason, evidence = verdict(e)
        attempt.update({"n": n, "verdict": status, "reason_code": reason,
                        "entry_kind": r.data["entry_kind"],
                        "setup_notes": r.data["setup_notes"],
                        "expected_sink_args_contain_payload":
                        r.data["expected_sink_args_contain_payload"],
                        "payload_variants": r.data.get("payload_variants", []), **spent})
        attempts.append(attempt)
        final = (status, reason, evidence)

        # NOT_REPRODUCED の後は再生成しない(「出るまで試す」は誤検知を増やす)
        retryable = reason in REGENERATE or (reason == REGENERATE_ONCE and not sink_retry_used)
        if status != "INCONCLUSIVE" or not retryable or n == settings["max_poc_attempts"]:
            break
        sink_retry_used = sink_retry_used or reason == REGENERATE_ONCE
        feedback = feedback_text(reason, extra["violations"], extra["stderr"])

    status, reason, evidence = final
    # 実際に呼んだ形が分かったら、候補の repro_hint ではなくそちらから到達性を引く
    if attempts and attempts[-1].get("entry_kind"):
        reach = _REACHABILITY.get(attempts[-1]["entry_kind"], "unknown")
    return _record(status, reason, evidence=evidence, reachability=reach, attempts=attempts)


def _attempt(runner, targets, kind, adapter, hooks, own,
             deadline) -> tuple[dict, Evidence, dict]:
    """1回の PoC で、Lint と Run C / N / X を行い、観測をまとめる。

    3つ目の戻り値は再生成のフィードバック用で、レポートには載せない。
    """
    e = Evidence(hooks=hooks)
    nonce = runner.nonce
    record = {"poc_source": runner.hide(runner.poc_source), "runs": {}}
    extra = {"violations": [], "stderr": ""}
    # 連結済みノンスと秘密値の直書きを落とす。分割した部分は PoC には渡っていない
    result = lint_poc(runner.poc_source, adapter, target_modules=targets,
                     nonces=[nonce.joined, runner.secret or ""])
    record["lint"] = {
        "reason_code": result.reason_code,
        "violations": [f"{v.rule}:{v.line}: {v.message}" for v in result.violations],
    }
    extra["violations"] = list(result.violations)
    if result.reason_code == "E_POC_SYNTAX":
        e.poc_syntax = False
        return record, e, extra
    if result.reason_code is not None:
        e.lint_ok = False
        return record, e, extra

    control = runner.execute("C")
    record["runs"]["C"] = control.summary(runner.hide)
    stderr = control.result.stderr
    problem = env_problem(stderr, own)
    e.no_proc = problem == "no_proc"
    e.env_deps = problem == "deps"
    e.target_invoked = bool(control.data.get("invokes")) and \
        control.data.get("target_loaded") is not False
    # 良性入力で対象が例外を投げたなら、PoC がそれを握り潰して正常終了していても
    # 対照は成立していない。入力の渡し方が違う可能性があるので、PoC を書き直させる
    control_errors = invoke_errors(control.data)
    e.control_ok = (control.result.ok and not control.data.get("error")
                    and not control_errors)
    e.control_oracle = control.oracle
    # Run C の sink_reached は「良性入力がシンクまで届いた」の意味(ハーネス側で
    # 実行種別ごとに痕跡の意味を変えている)。対象が入力を運ぶ経路の有無を見る
    e.control_sink_reached = bool(control.data.get("sink_reached"))
    e.env_gap = bool(control.data.get("env_gaps"))
    extra["stderr"] = runner.hide(stderr[-2000:])
    if control_errors:
        # 握り潰された例外は標準エラーに出ないので、記録から再生成の手がかりを渡す
        extra["stderr"] = (extra["stderr"] + "\n良性入力で harness.invoke が記録した例外: "
                           + runner.hide("; ".join(control_errors[:5]))).strip()
    if e.no_proc or e.env_deps or not e.target_invoked or not e.control_ok or e.control_oracle:
        return record, e, extra

    variants = payloads.variants(kind, adapter, nonce)
    if hooks:
        # 無害化の確認には素の形(先頭の変種)を使う
        neutral = runner.execute("N", payload=variants[0].payload, variant="neutralized")
        record["runs"]["N"] = neutral.summary(runner.hide)
        e.neutral_oracle = neutral.oracle
        e.neutral_sink_payload = bool(neutral.data.get("sink_reached"))
        if e.neutral_oracle:
            extra["stderr"] = runner.hide(neutral.result.stderr[-2000:])
            return record, e, extra

    record["runs"]["X"] = []
    e.all_variants_ran = False
    unstable = False
    for variant in variants:
        if time.monotonic() > deadline:
            e.resource = True       # 時間切れを「再現しなかった」と読ませない
            break
        obs = runner.execute("X", payload=variant.payload, variant=variant.name)
        if obs.result.stderr:
            extra["stderr"] = runner.hide(obs.result.stderr[-2000:])
        entry = obs.summary(runner.hide)
        record["runs"]["X"].append(entry)
        if obs.result.crashed:
            e.resource = True
            break
        if obs.oracle:
            # 発火したら同じ変種をもう1回。2回一致しなければフレーキーとして判定不能
            again = runner.execute("X", payload=variant.payload, variant=variant.name)
            entry["repeat"] = [True, again.oracle]
            e.fired = again.oracle
            e.repeat_agreed = again.oracle
            break
        e.env_gap = e.env_gap or bool(obs.data.get("env_gaps"))
        if obs.data.get("secret_hits"):
            stable, differs = _existence(runner, variant, obs, entry)
            if stable and differs:
                entry["oracle"], entry["observed"] = True, "existence"
                e.fired = e.existence_only = True
                break
            unstable = unstable or not stable
    else:
        e.all_variants_ran = True
    if unstable and not e.fired:
        e.repeat_agreed = False     # 結果が実行ごとに揺れ、有無の違いを測れなかった
    return record, e, extra


def _existence(runner, variant, first: RunObservation, entry: dict) -> tuple[bool, bool]:
    """対象の結果が、ルートの外のファイルの有無で変わるか。(安定しているか, 変わるか)。

    対象が秘密ファイルに触れただけでは発火にしない。触れた後で拒む対象もあるため、
    対象からだけ無いように見せた実行(Run A)と、呼び出し側に見える結果を比べる。
    「有り・無し・有り・無し」と交互に流すので、時刻のように一方向に変わる出力を
    有無の違いと取り違えない。
    """
    runs = [first]
    for kind in ("A", "X", "A"):
        runs.append(runner.execute(kind, payload=variant.payload, variant=variant.name))
    entry["absence_control"] = [r.summary(runner.hide) for r in runs[1:]]
    if any(r.result.crashed for r in runs):
        return False, False
    present, absent, present2, absent2 = (r.visible() for r in runs)
    return present == present2 and absent == absent2, present != absent
