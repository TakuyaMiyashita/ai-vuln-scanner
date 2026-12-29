#!/usr/bin/env python3
"""T2-V のケースを機械的に抽出する（規則は同じディレクトリの SELECTION.md）。

使い方: python3 select.py <段> --work <作業ディレクトリ>

段は次の順に実行する。各段は作業ディレクトリのファイルだけを読み、<段>.json を書く。
ネットワークに触れるのは fetch だけ。

  fetch      OWASP Benchmark Python版を取得し snapshot.json を書く
  normalize  正解の一覧から対象クラスのケースを取り出し、入口の種類と依存を調べる
  exclude    呼び出せないケースと、追加の依存が要るケースを除く
  choose     陽性25件・陰性25件を選ぶ
"""
from __future__ import annotations

import os
import sys

# このファイルの名前は標準ライブラリの select と同じなので、スクリプトの
# ディレクトリが検索パスにあると subprocess などが壊れる。他の import より先に外す。
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.getcwd()) != _HERE]

import argparse
import ast
import csv
import hashlib
import json
import re
import subprocess
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------
# 規則の定数（抽出の前に固定する）
# --------------------------------------------------------------------------

# 規則の一部として固定した文字列。末尾の "v0.3" も含めて変更しない。
ORDER_PREFIX = "vulnverify-t2v-v0.3:"
TARGET_CWES = (22, 78, 89, 94, 95, 502, 918)
PER_LABEL = 25
ENTRY_KINDS = frozenset({"function_call", "wsgi_request", "asgi_request"})

# 標準ライブラリのほかに使ってよいモジュール。Flask と FastAPI、および
# それらと一緒に必ず入る依存。
PROVIDED_MODULES = frozenset(
    """flask werkzeug jinja2 markupsafe itsdangerous click blinker
    fastapi starlette pydantic pydantic_core anyio idna typing_extensions
    annotated_types""".split()
)

# 要確認: 取得元と構成。実行前に、配布元の文書で確かめること。
BENCHMARK_ZIP_URL = (
    "https://codeload.github.com/OWASP-Benchmark/BenchmarkPython/zip/{commit}"
)
EXPECTED_CSV = "expectedresults-0.1.csv"
TESTCODE_DIR = "testcode"
# 正解の一覧の列: ケース名, 分類, 脆弱か（true / false）, CWE 番号
COL_NAME, COL_REAL, COL_CWE = 0, 2, 3

ROUTE_METHODS = frozenset({"route", "get", "post", "put", "delete", "patch"})


# --------------------------------------------------------------------------
# 実行の記録
# --------------------------------------------------------------------------

def _git(cwd, *args):
    # GIT_DIR などで別のリポジトリに差し替えられないようにする
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(
        ["git", "-C", str(cwd), *args], capture_output=True, text=True, env=env
    )


def provenance(script, work=None) -> dict:
    """実行したコードを特定する情報を返す。

    git の作業ツリーの中では、未コミットの変更があるか、スクリプトか規則が
    コミットされていなければ拒否する。git の外では、その旨を記録して続ける。
    """
    script = Path(script).resolve()
    here = script.parent
    rules = here / "SELECTION.md"
    info = {
        "script_sha256": sha256_file(script),
        "rules_sha256": sha256_file(rules) if rules.exists() else None,
        "python": sys.version.split()[0],
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    if not any((d / ".git").exists() for d in (here, *here.parents)):
        info["git"] = {"available": False, "reason": "git の作業ツリーの外で実行した"}
        return info

    # .git があるのに git が使えない場合は、続行せずに止める
    try:
        top = _git(here, "rev-parse", "--show-toplevel")
        head = _git(here, "rev-parse", "--verify", "HEAD")
        status = _git(here, "status", "--porcelain", "--untracked-files=all")
        tracked = _git(here, "ls-files", "--error-unmatch", script.name, rules.name)
    except OSError as e:
        raise SystemExit(f"git を実行できない: {e}")
    for r in (top, head, status):
        if r.returncode != 0:
            raise SystemExit(f"git の状態を確かめられない: {r.stderr.strip()}")
    if tracked.returncode != 0:
        raise SystemExit("スクリプトか SELECTION.md がコミットされていない")
    if status.stdout.strip():
        raise SystemExit(
            "作業ツリーに未コミットの変更があるため実行しない:\n" + status.stdout
        )
    if work is not None:
        root, target = Path(top.stdout.strip()).resolve(), Path(work).resolve()
        if target == root or root in target.parents:
            raise SystemExit("--work にはリポジトリの外のディレクトリを指定すること")
    info["git"] = {"available": True, "head": head.stdout.strip(), "clean": True}
    return info


def check_chain(current: dict, previous: dict, name: str, same_commit: bool) -> None:
    """前段の出力が、今と同じ条件で作られたことを確かめる。"""
    cur, prev = current["git"], previous["git"]
    if cur["available"] and not prev["available"]:
        raise SystemExit(f"{name} は git の外で作られているため使えない")
    if not same_commit:
        return
    if (
        cur.get("head") != prev.get("head")
        or current["script_sha256"] != previous["script_sha256"]
    ):
        raise SystemExit(f"{name} は別の版のスクリプトで作られているため使えない")


# --------------------------------------------------------------------------
# ファイルの読み書き
# --------------------------------------------------------------------------

def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Work:
    """作業ディレクトリ。出力の上書きはしない。"""

    def __init__(self, path, prov: dict):
        self.path = Path(path)
        self.prov = prov
        self.inputs: dict[str, str] = {}

    def load(self, name: str, same_commit: bool = True) -> dict:
        p = self.path / f"{name}.json"
        if not p.exists():
            raise SystemExit(f"{p.name} がない。前の段を先に実行すること")
        data = json.loads(p.read_text(encoding="utf-8"))
        check_chain(self.prov, data["provenance"], p.name, same_commit)
        self.inputs[p.name] = sha256_file(p)
        return data

    def new_file(self, filename: str) -> Path:
        self.path.mkdir(parents=True, exist_ok=True)
        p = self.path / filename
        if p.exists():
            raise SystemExit(
                f"{filename} は既にある。やり直す場合は別の作業ディレクトリを使い、"
                "両方の結果を残すこと"
            )
        return p

    def save(self, name: str, body: dict) -> None:
        p = self.new_file(f"{name}.json")
        data = {"stage": name, "provenance": self.prov, "inputs": self.inputs, **body}
        tmp = p.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        tmp.replace(p)


# --------------------------------------------------------------------------
# normalize
# --------------------------------------------------------------------------

def parse_expected(text: str) -> list[dict]:
    """正解の一覧を読む。見出しと、対象外のクラスは除く。"""
    cases = []
    for row in csv.reader(text.splitlines()):
        if len(row) <= COL_CWE or row[0].lstrip().startswith("#"):
            continue
        real = row[COL_REAL].strip().lower()
        if real not in ("true", "false"):
            raise SystemExit(f"正解の一覧を解釈できない行がある: {row}")
        cwe = int(row[COL_CWE])
        if cwe in TARGET_CWES:
            cases.append(
                {"id": row[COL_NAME].strip(), "cwe": cwe, "positive": real == "true"}
            )
    return cases


def entry_kind(tree: ast.AST) -> str | None:
    """Flask のルートとして登録された関数があれば wsgi_request。なければ None。"""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                if (
                    isinstance(d, ast.Call)
                    and isinstance(d.func, ast.Attribute)
                    and d.func.attr in ROUTE_METHODS
                ):
                    return "wsgi_request"
    return None


def imported_names(tree: ast.AST, path: str) -> set[str]:
    """import される名前。from a import b は a と a.b の両方を返す。"""
    package = path.split("/")[:-1]
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module.split(".") if node.module else []
            if node.level:
                base = package[: len(package) - (node.level - 1)] + base
            prefix = ".".join(base)
            if prefix:
                names.add(prefix)
            names.update(".".join([*base, a.name]) for a in node.names if a.name != "*")
    return names


def extra_modules(path: str, sources: dict[str, str]) -> list[str]:
    """path と、そこから読み込まれるベンチマーク内のモジュールが要する追加の依存。

    sources は、ベンチマーク内の相対パスから Python のソースへの対応。
    """
    local_roots = {p.split("/")[0].removesuffix(".py") for p in sources}
    extra, seen, queue = set(), set(), [path]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        for name in imported_names(ast.parse(sources[current]), current):
            parts = name.split(".")
            if parts[0] in local_roots:
                # a.b.c の読み込みでは a と a.b の __init__.py も実行される
                for n in range(1, len(parts) + 1):
                    stem = "/".join(parts[:n])
                    for candidate in (f"{stem}.py", f"{stem}/__init__.py"):
                        if candidate in sources:
                            queue.append(candidate)
            elif parts[0] not in sys.stdlib_module_names | PROVIDED_MODULES:
                extra.add(parts[0])
    return sorted(extra)


def read_benchmark(path) -> tuple[str, dict[str, str]]:
    """（正解の一覧, Python のソース）を返す。ディスクには展開しない。"""
    expected, sources = None, {}
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            inner = n.partition("/")[2]  # 先頭の "<リポジトリ名>-<コミット>/" を除く
            if inner == EXPECTED_CSV:
                expected = z.read(n).decode("utf-8-sig")
            elif inner.endswith(".py"):
                sources[inner] = z.read(n).decode("utf-8-sig")
    if expected is None:
        raise SystemExit(f"{EXPECTED_CSV} がない。構成の定数が実物と合っていない")
    return expected, sources


def describe_cases(expected: str, sources: dict[str, str]) -> list[dict]:
    cases = parse_expected(expected)
    for c in cases:
        path = f"{TESTCODE_DIR}/{c['id']}.py"
        if path not in sources:
            raise SystemExit(f"{path} がない。構成の定数が実物と合っていない")
        c["entry_kind"] = entry_kind(ast.parse(sources[path]))
        c["extra_modules"] = extra_modules(path, sources)
    return cases


# --------------------------------------------------------------------------
# exclude
# --------------------------------------------------------------------------

def exclude_reason(case: dict) -> str | None:
    if case["entry_kind"] not in ENTRY_KINDS:
        return "entry_kind"
    if case["extra_modules"]:
        return "extra_dependency"
    return None


# --------------------------------------------------------------------------
# choose
# --------------------------------------------------------------------------

def order_key(case_id: str) -> str:
    return hashlib.sha256((ORDER_PREFIX + case_id).encode("utf-8")).hexdigest()


def allocate(classes, total: int) -> dict[int, int]:
    """均等に割り当て、余りは CWE 番号の小さいクラスから 1 件ずつ足す。"""
    classes = sorted(classes)
    base, rest = divmod(total, len(classes))
    return {c: base + (n < rest) for n, c in enumerate(classes)}


def choose(cases: list[dict], classes, positive: bool, total: int = PER_LABEL) -> dict:
    """片方のラベルのケースを選ぶ。

    classes は、除外の前の母集団に 1 件以上あるクラス。除外で 0 件になった
    クラスにも割り当て、足りない分は全クラスを通した並び順で補う。
    """
    pool = sorted(
        (c for c in cases if c["positive"] is positive),
        key=lambda c: order_key(c["id"]),
    )
    quota = allocate(classes, total)
    picked = []
    for cwe, n in quota.items():
        picked += [c for c in pool if c["cwe"] == cwe][:n]
    taken = {c["id"] for c in picked}
    supplement = [c for c in pool if c["id"] not in taken][: total - len(picked)]

    def brief(cs):
        return [{"id": c["id"], "cwe": c["cwe"]} for c in cs]

    return {
        "quota": quota,
        "allocated": brief(picked),
        "supplemented": brief(supplement),
        "shortage": total - len(picked) - len(supplement),
    }


# --------------------------------------------------------------------------
# 段
# --------------------------------------------------------------------------

def http_get(url: str, dest: Path) -> None:
    """ネットワークに触れるのはここだけ（fetch から呼ぶ）。"""
    req = urllib.request.Request(url, headers={"User-Agent": "bench-select/1.0"})
    tmp = dest.with_name(dest.name + ".part")
    try:
        with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
    except OSError as e:
        raise SystemExit(f"取得に失敗した（{e}）: {url}")
    tmp.replace(dest)


def cmd_fetch(w: Work, args) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        raise SystemExit("--commit に 40 桁のコミットハッシュを指定すること")
    w.new_file("snapshot.json")  # 取得済みなら、取り直さずに止める
    url, dest = BENCHMARK_ZIP_URL.format(commit=args.commit), w.path / "benchmark.zip"
    http_get(url, dest)
    w.save("snapshot", {
        "url": url,
        "benchmark_commit": args.commit,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "sha256": sha256_file(dest),
    })


def cmd_normalize(w: Work, args) -> None:
    # 規則を直してやり直すときも同じスナップショットを使うので、版の一致は求めない
    snap = w.load("snapshot", same_commit=False)
    path = w.path / "benchmark.zip"
    if sha256_file(path) != snap["sha256"]:
        raise SystemExit("benchmark.zip の sha256 が snapshot.json と一致しない")
    cases = describe_cases(*read_benchmark(path))
    if not cases:
        raise SystemExit("対象クラスのケースが 0 件。列の定数が実物と合っていない")
    counts = Counter(
        f"CWE-{c['cwe']} {'positive' if c['positive'] else 'negative'}" for c in cases
    )
    w.save("normalize", {
        "classes": sorted({c["cwe"] for c in cases}),
        "counts": dict(sorted(counts.items())),
        "cases": cases,
    })


def cmd_exclude(w: Work, args) -> None:
    data = w.load("normalize")
    kept, excluded = [], []
    for c in data["cases"]:
        reason = exclude_reason(c)
        if reason:
            excluded.append({**c, "reason": reason})
        else:
            kept.append(c)
    w.save("exclude", {
        "classes": data["classes"],
        "counts": {
            "input": len(data["cases"]),
            "kept": len(kept),
            "excluded": dict(sorted(Counter(e["reason"] for e in excluded).items())),
        },
        "cases": kept,
        "excluded": excluded,
    })


def cmd_choose(w: Work, args) -> None:
    data = w.load("exclude")
    w.save("choose", {
        "prefix": ORDER_PREFIX,
        "positive": choose(data["cases"], data["classes"], True),
        "negative": choose(data["cases"], data["classes"], False),
    })


STAGES = {
    "fetch": cmd_fetch,
    "normalize": cmd_normalize,
    "exclude": cmd_exclude,
    "choose": cmd_choose,
}


def main(argv=None) -> None:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="stage", required=True)
    for name in STAGES:
        s = sub.add_parser(name)
        s.add_argument("--work", required=True, help="作業ディレクトリ（リポジトリの外）")
        if name == "fetch":
            s.add_argument("--commit", required=True)
    args = p.parse_args(argv)
    prov = provenance(__file__, args.work)
    if not prov["git"]["available"]:
        print("注意: git の情報がないまま実行する（出力に記録する）", file=sys.stderr)
    STAGES[args.stage](Work(args.work, prov), args)


if __name__ == "__main__":
    main()
