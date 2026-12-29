#!/usr/bin/env python3
"""T3 の候補を機械的に抽出する（規則は同じディレクトリの SELECTION.md）。

使い方: python3 select.py <段> --work <作業ディレクトリ>

段は次の順に実行する。各段は作業ディレクトリのファイルだけを読み、<段>.json を書く。
ネットワークに触れるのは fetch と fetch_pkg だけ。

  fetch            OSV の一括データと SecBench.js を取得し snapshot.json を書く
  normalize        入口の項目を作る（alias でまとめ、ID を決める）
  classify         CWE で絞る
  fetch_pkg --what meta      レジストリのメタデータと修正コミットの日時を取得する
  exclude_meta     メタデータだけで判定できる除外
  fetch_pkg --what archive   パッケージの実物を取得する
  exclude_pkg      パッケージの実物が要る除外
  stratify         学習カットオフの前後に分ける
  order            各層の中をハッシュ順に並べる
  report           件数の表（report.md）を書く

採用（環境構築の成否）はこのスクリプトでは決めない。
"""
from __future__ import annotations

import os
import sys

# このファイルの名前は標準ライブラリの select と同じなので、スクリプトの
# ディレクトリが検索パスにあると subprocess などが壊れる。他の import より先に外す。
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.getcwd()) != _HERE]

import argparse
import hashlib
import json
import re
import subprocess
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

# --------------------------------------------------------------------------
# 規則の定数（抽出の前に固定する）
# --------------------------------------------------------------------------

# 規則の一部として固定した文字列。末尾の "v0.3" も含めて変更しない。
ORDER_PREFIX = "vulnverify-t3-v0.3:"
CUTOFF_BOUNDARY = datetime(2026, 11, 1, tzinfo=timezone.utc)
TARGET_CWES = frozenset(
    {"CWE-22", "CWE-78", "CWE-89", "CWE-94", "CWE-95", "CWE-502", "CWE-918"}
)
MAX_LOC = 20_000
SOURCE_SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".ts")
LOC_EXCLUDED_DIRS = frozenset({"test", "tests", "node_modules"})
MIN_PYTHON = (3, 10, 0)
MIN_NODE = (22, 0, 0)

ECOSYSTEMS = ("PyPI", "npm")

# 要確認: 以下の OSV の欄は、実データを開かず、スキーマの知識だけで決めた。
# OSV のスキーマ文書では database_specific の中身は提供元の自由で、GHSA 由来の
# 項目が cwe_ids と nvd_published_at を持つ、という理解に基づく。確認は必ず文書で
# 行うこと。実データで確かめると、規則を固定する前に候補を見たことになる。
# 欄の名前を外していれば CWE が 1 件も取れず、classify がエラーで止まる。
OSV_CWE_PATHS = (
    ("database_specific", "cwe_ids"),
    ("affected", "database_specific", "cwe_ids"),
)
OSV_CVE_PUBLISHED_PATH = ("database_specific", "nvd_published_at")

# 要確認: 取得元の URL。実行前に、配布元の文書で確かめること。
OSV_BULK_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
SECBENCH_ZIP_URL = "https://codeload.github.com/cristianstaicu/SecBench.js/zip/{commit}"

# 要確認: SecBench.js の構成。「<ラベル>/<項目>/package.json」に下の欄がある、
# という理解に基づく。ラベルは英小文字だけにして比べる（"command-injection" など）。
SECBENCH_LABEL_TO_CWE = {
    "pathtraversal": "CWE-22",
    "commandinjection": "CWE-78",
    "codeinjection": "CWE-94",
}
SECBENCH_ID_FIELD = "id"
SECBENCH_FIXED_FIELD = "fixedVersion"
SECBENCH_FIX_COMMIT_FIELD = "fixCommit"

# OSI 承認ライセンスの SPDX 識別子。廃止された旧表記も含む。
# 要確認: SPDX License List の「OSI Approved」列と照合すること。
OSI_SPDX = frozenset(
    """0BSD AFL-3.0 AGPL-3.0 AGPL-3.0-only AGPL-3.0-or-later Apache-2.0
    Artistic-2.0 BlueOak-1.0.0 BSD-2-Clause BSD-3-Clause BSL-1.0 CDDL-1.0
    ECL-2.0 EPL-1.0 EPL-2.0 EUPL-1.2 GPL-2.0 GPL-2.0-only GPL-2.0-or-later
    GPL-3.0 GPL-3.0-only GPL-3.0-or-later ISC LGPL-2.1 LGPL-2.1-only
    LGPL-2.1-or-later LGPL-3.0 LGPL-3.0-only LGPL-3.0-or-later MIT MIT-0
    MPL-1.1 MPL-2.0 MS-PL NCSA PostgreSQL Python-2.0 Unlicense UPL-1.0
    Zlib ZPL-2.1""".split()
)
_OSI_BY_LOWER = {s.lower(): s for s in OSI_SPDX}

# 自由記述のライセンス欄の対応表（小文字で完全一致）。どの版か決まらない表記
# （"BSD"、"GPL"、"Apache" など）は載せない。候補を見てから足すこともしない。
LICENSE_ALIASES = {
    "mit license": "MIT",
    "the mit license": "MIT",
    "the mit license (mit)": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "isc license": "ISC",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "gplv2": "GPL-2.0-only",
    "gplv3": "GPL-3.0-only",
    "gplv3+": "GPL-3.0-or-later",
    "lgplv3": "LGPL-3.0-only",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
}

# 除外の理由。この順に判定し、最初に当たったものを 1 件だけ記録する。
META_REASONS = (
    "no_fixed_version",
    "no_fix_commit_url",
    "metadata_unavailable",
    "license_not_osi_or_unknown",
    "runtime_excluded",
)
PKG_REASONS = (
    "package_unavailable",
    "too_large",
    "no_pure_python_wheel",
    "native_build",
    "install_script",
)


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

def _dig(obj, path) -> list:
    """path をたどって値を集める。途中のリストは全要素を見る。"""
    if isinstance(obj, list):
        return [v for o in obj for v in _dig(o, path)]
    if not path:
        return [] if obj is None else [obj]
    if not isinstance(obj, dict):
        return []
    return _dig(obj.get(path[0]), path[1:])


def cwes_of(advisory: dict) -> list[str]:
    """付いている CWE をすべて返す（対象外のものも含む）。"""
    found = {v for p in OSV_CWE_PATHS for v in _dig(advisory, p) if isinstance(v, str)}
    return sorted(found)


def _cve_key(cve: str):
    m = re.fullmatch(r"CVE-(\d+)-(\d+)", cve)
    return (0, int(m[1]), int(m[2]), cve) if m else (1, 0, 0, cve)


def choose_id(ids) -> str | None:
    """CVE があれば CVE、なければ GHSA。複数あれば CVE は番号順、GHSA は文字列順の先頭。"""
    cves = [i for i in ids if i.startswith("CVE-")]
    if cves:
        return min(cves, key=_cve_key)
    return min((i for i in ids if i.startswith("GHSA-")), default=None)


def group_by_alias(records: list[dict]) -> list[list[dict]]:
    """id と aliases のどれかを共有するレコードを 1 つにまとめる。"""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for r in records:
        for alias in r["aliases"]:
            parent[find(alias)] = find(r["id"])
    groups: dict[str, list[dict]] = {}
    for r in records:
        groups.setdefault(find(r["id"]), []).append(r)
    return list(groups.values())


def slim_osv(adv: dict) -> dict:
    """OSV の 1 件から、判定に使う欄だけを取り出す。"""
    affected = []
    for a in adv.get("affected") or []:
        pkg = a.get("package") or {}
        if pkg.get("ecosystem") not in ECOSYSTEMS or not pkg.get("name"):
            continue
        ranges = [
            r.get("events") or []
            for r in a.get("ranges") or []
            if r.get("type") in ("ECOSYSTEM", "SEMVER")
        ]
        affected.append(
            {"ecosystem": pkg["ecosystem"], "name": pkg["name"], "ranges": ranges}
        )
    return {
        "source": "osv",
        "id": adv["id"],
        "aliases": list(adv.get("aliases") or []),
        "cwes": cwes_of(adv),
        "affected": affected,
        "references": [r["url"] for r in adv.get("references") or [] if r.get("url")],
        "published": [d for d in [adv.get("published")] if d],
        "cve_published": _dig(adv, OSV_CVE_PUBLISHED_PATH),
    }


def slim_secbench(label: str, pkg: dict) -> dict | None:
    """SecBench.js の package.json 1 件から項目を作る。対象外のラベルは None。"""
    cwe = SECBENCH_LABEL_TO_CWE.get(re.sub(r"[^a-z]", "", label.lower()))
    if cwe is None:
        return None
    deps = pkg.get("dependencies") or {}
    fixed = str(pkg.get(SECBENCH_FIXED_FIELD) or "")
    affected = []
    # 対象は依存の先頭。脆弱版はそこに固定された版
    for name, version in list(deps.items())[:1]:
        events = [{"introduced": "0"}]
        if version_key(fixed):
            events.append({"fixed": fixed})
        affected.append(
            {
                "ecosystem": "npm",
                "name": name,
                "ranges": [events],
                "version": str(version).lstrip("^~=v "),
            }
        )
    commit = str(pkg.get(SECBENCH_FIX_COMMIT_FIELD) or "")
    return {
        "source": "secbench",
        "id": str(pkg.get(SECBENCH_ID_FIELD) or "").strip(),
        "aliases": [],
        "cwes": [cwe],
        "affected": affected,
        "references": [commit] if commit.startswith("http") else [],
        "published": [],
        "cve_published": [],
    }


def _has_fixed(affected: dict) -> bool:
    return any(e.get("fixed") for events in affected["ranges"] for e in events)


def choose_package(records: list[dict]) -> dict | None:
    """評価に使うパッケージを 1 つ決める。

    SecBench.js の項目があればそのパッケージ。なければ、修正版があるものを優先し、
    （エコシステム, パッケージ名）の文字列順の先頭。
    """
    osv = [a for r in records if r["source"] == "osv" for a in r["affected"]]
    sec = [a for r in records if r["source"] == "secbench" for a in r["affected"]]
    if sec:
        base = min(sec, key=lambda a: (a["name"], a["version"]))
    elif osv:
        base = min(osv, key=lambda a: (not _has_fixed(a), a["ecosystem"], a["name"]))
    else:
        return None
    same = [
        a
        for a in osv
        if (a["ecosystem"], a["name"]) == (base["ecosystem"], base["name"])
    ]
    # OSV に同じパッケージの範囲があればそれを使い、なければ SecBench.js の記載を使う
    ranges = [ev for a in (same or [base]) for ev in a["ranges"]]
    return {
        "ecosystem": base["ecosystem"],
        "name": base["name"],
        "ranges": ranges,
        "version": base.get("version"),
    }


def normalize(records: list[dict]) -> tuple[list[dict], int]:
    """（項目, CVE も GHSA もなく除いた件数）を返す。"""
    items, no_id = [], 0
    unnamed = [r for r in records if not r["id"]]
    no_id += len(unnamed)
    for group in group_by_alias([r for r in records if r["id"]]):
        ids = {i for r in group for i in (r["id"], *r["aliases"])}
        chosen = choose_id(ids)
        if chosen is None:
            no_id += 1
            continue

        def merged(field):
            return sorted({v for r in group for v in r[field]})

        items.append(
            {
                "id": chosen,
                "all_ids": sorted(ids),
                "sources": sorted({r["source"] for r in group}),
                "cwes": merged("cwes"),
                "references": merged("references"),
                "published": merged("published"),
                "cve_published": merged("cve_published"),
                "package": choose_package(group),
            }
        )
    return sorted(items, key=lambda i: i["id"]), no_id


def read_osv_zip(path) -> list[dict]:
    with zipfile.ZipFile(path) as z:
        return [
            slim_osv(json.loads(z.read(n)))
            for n in sorted(z.namelist())
            if n.endswith(".json")
        ]


def read_secbench_zip(path) -> list[dict]:
    records = []
    with zipfile.ZipFile(path) as z:
        for n in sorted(z.namelist()):
            parts = PurePosixPath(n).parts  # <root>/<ラベル>/<項目>/package.json
            if len(parts) == 4 and parts[3] == "package.json":
                rec = slim_secbench(parts[1], json.loads(z.read(n)))
                if rec:
                    records.append(rec)
    if not records:
        raise SystemExit("SecBench.js の項目が 0 件。構成の定数が実物と合っていない")
    return records


# --------------------------------------------------------------------------
# classify
# --------------------------------------------------------------------------

def classify(items: list[dict]) -> tuple[list[dict], dict]:
    kept, dropped = [], {"no_cwe": 0, "other_cwe": 0}
    for it in items:
        hit = sorted(TARGET_CWES.intersection(it["cwes"]))
        if hit:
            kept.append({**it, "target_cwes": hit})
        else:
            dropped["other_cwe" if it["cwes"] else "no_cwe"] += 1
    return kept, dropped


# --------------------------------------------------------------------------
# 版・実行環境・ライセンスの判定
# --------------------------------------------------------------------------

def version_key(v: str):
    """正式版の比較キー。プレリリースなど、解釈しない表記は None。"""
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:\.post(\d+))?(?:\+[0-9A-Za-z.-]+)?", v.strip())
    if not m:
        return None
    nums = [int(x) for x in m[1].split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    return tuple(nums), int(m[2]) if m[2] else -1


def choose_vulnerable_version(versions, ranges) -> str | None:
    """修正版がある範囲に入る正式版のうち、最も新しいもの。"""
    spans = []
    for events in ranges:
        start = None
        for e in events:
            if "introduced" in e:
                start = version_key(e["introduced"])
            elif "fixed" in e and start is not None:
                end = version_key(e["fixed"])
                if end is not None:
                    spans.append((start, end))
                start = None
    hits = [
        (version_key(v), v)
        for v in versions
        if version_key(v) is not None
        and any(lo <= version_key(v) < hi for lo, hi in spans)
    ]
    return max(hits)[1] if hits else None


INF = (10**9, 0, 0)


def _bounds(text: str):
    """"3.9"、"18.x" などを [下限, 上限) にする。解釈できなければ None。"""
    m = re.fullmatch(r"[v=]*(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?", text)
    if not m:
        return None
    nums = []
    for g in m.groups():
        if g is None or not g.isdigit():
            break
        nums.append(int(g))
    if not nums:
        return (0, 0, 0), INF
    lo = tuple(nums + [0] * (3 - len(nums)))
    hi = tuple(nums[:-1] + [nums[-1] + 1] + [0] * (3 - len(nums)))
    return lo, hi


def python_allowed(spec: str | None) -> bool:
    """Python 3.10 以上を 1 つでも許すか。書かれていない・解釈できない場合は True。"""
    if not spec or not spec.strip():
        return True
    lo, hi = MIN_PYTHON, INF
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(~=|===?|!=|<=|>=|<|>)\s*(\d+(?:\.\d+){0,2})(\.\*)?", part)
        if not m:
            return True
        op, ver, star = m.groups()
        if op == "!=":
            continue  # 特定の版だけの除外では、3.10 以上すべての排除にはならない
        nums = [int(x) for x in ver.split(".")]
        exact = tuple(nums + [0] * (3 - len(nums)))
        after = (exact[0], exact[1], exact[2] + 1)
        if op == ">=":
            lo = max(lo, exact)
        elif op == ">":
            lo = max(lo, after)
        elif op == "<":
            hi = min(hi, exact)
        elif op == "<=":
            hi = min(hi, after)
        elif op == "~=":
            if len(nums) < 2:
                return True
            lo = max(lo, exact)
            hi = min(hi, _bounds(".".join(map(str, nums[:-1])))[1])
        else:  # == と ===
            b_lo, b_hi = _bounds(ver) if star else (exact, after)
            lo, hi = max(lo, b_lo), min(hi, b_hi)
    return lo < hi


def _node_comparator(token: str):
    m = re.fullmatch(r"(>=|<=|>|<|~>|~|\^|)(.+)", token)
    b = _bounds(m[2]) if m else None
    if b is None:
        return None
    op, (lo, hi) = m[1], b
    if op == ">=":
        return lo, INF
    if op == ">":
        return hi, INF
    if op == "<":
        return (0, 0, 0), lo
    if op == "<=":
        return (0, 0, 0), hi
    if op == "^" and lo[0] > 0:
        return lo, (lo[0] + 1, 0, 0)
    if op in ("~", "~>") and lo[0] > 0 and hi[0] == lo[0]:
        return lo, (lo[0], lo[1] + 1, 0)
    return lo, hi  # 演算子なし。メジャー 0 の ^ と ~ は 22 以上に関係しない


def node_allowed(spec) -> bool:
    """Node 22 以上を 1 つでも許すか。書かれていない・解釈できない場合は True。"""
    if not isinstance(spec, str) or not spec.strip():
        return True
    for alternative in spec.split("||"):
        text = re.sub(r"(\S+)\s+-\s+(\S+)", r">=\1 <=\2", alternative)
        text = re.sub(r"(>=|<=|~>|>|<|=|~|\^)\s+", r"\1", text)
        lo, hi = MIN_NODE, INF
        for token in text.split():
            c = _node_comparator(token)
            if c is None:
                return True
            lo, hi = max(lo, c[0]), min(hi, c[1])
        if lo < hi:
            return True
    return False


def license_ok(raw) -> bool:
    """SPDX の式として OSI 承認のライセンスで使えるか。解釈できなければ False。"""
    if not isinstance(raw, str) or not raw.strip():
        return False
    alias = LICENSE_ALIASES.get(" ".join(raw.lower().split()))
    if alias:
        return alias in OSI_SPDX
    tokens = re.findall(r"[()]|[^\s()]+", raw)
    pos = 0

    def peek():
        return tokens[pos].upper() if pos < len(tokens) else None

    def atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("途中で終わっている")
        tok = tokens[pos]
        pos += 1
        if tok == "(":
            value = either()
            if peek() != ")":
                raise ValueError("括弧が閉じていない")
            pos += 1
            return value
        return tok.lower() in _OSI_BY_LOWER

    def both() -> bool:
        nonlocal pos
        value = atom()
        while peek() == "AND":
            pos += 1
            value = atom() and value
        return value

    def either() -> bool:
        nonlocal pos
        value = both()
        while peek() == "OR":
            pos += 1
            value = both() or value
        return value

    try:
        value = either()
    except ValueError:
        return False
    return value and pos == len(tokens)  # WITH 句や自由記述が残れば False


# --------------------------------------------------------------------------
# 修正コミット
# --------------------------------------------------------------------------

_GITHUB_COMMIT = re.compile(
    r"https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/(?:pull/\d+/)?commits?/([0-9a-fA-F]{7,40})(?![0-9a-zA-Z])"
)
_GITLAB_COMMIT = re.compile(
    r"https?://gitlab\.com/(.+?)/(?:-/)?commit/([0-9a-fA-F]{7,40})(?![0-9a-zA-Z])"
)


def commit_api_urls(references) -> list[str]:
    """参照に含まれる修正コミット（GitHub・gitlab.com）の、日時を取る API の URL。"""
    urls = set()
    for ref in references:
        if m := _GITHUB_COMMIT.match(ref):
            urls.add(f"https://api.github.com/repos/{m[1]}/{m[2]}/commits/{m[3].lower()}")
        elif m := _GITLAB_COMMIT.match(ref):
            project = urllib.parse.quote(m[1], safe="")
            urls.add(
                f"https://gitlab.com/api/v4/projects/{project}"
                f"/repository/commits/{m[2].lower()}"
            )
    return sorted(urls)


def committer_date(payload: dict) -> str | None:
    """GitHub・GitLab のコミット API の応答から committer 日時を取る。"""
    if "committed_date" in payload:
        return payload["committed_date"]
    return ((payload.get("commit") or {}).get("committer") or {}).get("date")


# --------------------------------------------------------------------------
# 除外
# --------------------------------------------------------------------------

def meta_reason(item: dict, meta: dict) -> str | None:
    pkg = item["package"]
    if pkg is None or not _has_fixed(pkg):
        return "no_fixed_version"
    if not commit_api_urls(item["references"]):
        return "no_fix_commit_url"
    if meta.get("status") != "ok":
        return "metadata_unavailable"
    if not license_ok(meta.get("license")):
        return "license_not_osi_or_unknown"
    if pkg["ecosystem"] == "PyPI":
        allowed = python_allowed(meta.get("requires_python"))
    else:
        allowed = node_allowed(meta.get("engines_node"))
    return None if allowed else "runtime_excluded"


def has_pure_wheel(filenames) -> bool:
    for f in filenames:
        if f.endswith(".whl"):
            tags = f[: -len(".whl")].split("-")[-3:]
            if len(tags) == 3 and "py3" in tags[0].split(".") and tags[1:] == ["none", "any"]:
                return True
    return False


def _members(path):
    """アーカイブのファイルを（パス, 開く関数）で返す。ディスクには展開しない。"""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                if not i.is_dir():
                    yield PurePosixPath(i.filename), lambda i=i: z.open(i)
    else:
        with tarfile.open(path) as t:
            for m in t:
                if m.isfile():
                    yield PurePosixPath(m.name), lambda m=m: t.extractfile(m)


def inspect_archive(path) -> dict:
    """行数、binding.gyp の有無、package.json の scripts を調べる。"""
    loc, gyp, scripts = 0, False, {}
    for name, opener in _members(path):
        inner = name.parts[1:]  # 先頭は "package/" や "<名前>-<版>/"
        if not inner:
            continue
        if "node_modules" not in inner and inner[-1] == "binding.gyp":
            gyp = True
        if inner == ("package.json",):
            with opener() as f:
                scripts = json.loads(f.read().decode("utf-8-sig")).get("scripts") or {}
        if name.suffix in SOURCE_SUFFIXES and not LOC_EXCLUDED_DIRS.intersection(inner[:-1]):
            with opener() as f:
                loc += sum(1 for line in f if line.strip())
    return {"loc": loc, "binding_gyp": gyp, "scripts": sorted(scripts)}


def pkg_reason(ecosystem: str, filenames, archive: dict | None) -> str | None:
    if archive is None:
        return "package_unavailable"
    if archive["loc"] > MAX_LOC:
        return "too_large"
    if ecosystem == "PyPI":
        return None if has_pure_wheel(filenames) else "no_pure_python_wheel"
    if archive["binding_gyp"]:
        return "native_build"
    if {"install", "postinstall"}.intersection(archive["scripts"]):
        return "install_script"
    return None


# --------------------------------------------------------------------------
# 層と並び順
# --------------------------------------------------------------------------

def parse_date(s) -> datetime | None:
    if not isinstance(s, str):
        return None
    try:
        d = datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def earliest(dates) -> datetime | None:
    return min((d for d in map(parse_date, dates) if d), default=None)


def stratum_of(dates) -> str:
    """取れた日付の最小が境界以降なら post。1 つも取れなければ pre。"""
    d = earliest(dates)
    return "post" if d is not None and d >= CUTOFF_BOUNDARY else "pre"


def item_dates(item: dict, meta: dict) -> list:
    return [*item["published"], *item["cve_published"], *meta.get("fix_dates", [])]


def order_key(item_id: str) -> str:
    return hashlib.sha256((ORDER_PREFIX + item_id).encode("utf-8")).hexdigest()


def order_ids(ids) -> list[str]:
    return sorted(ids, key=order_key)


# --------------------------------------------------------------------------
# ネットワーク（fetch と fetch_pkg だけが使う）
# --------------------------------------------------------------------------

def http_get(url: str, dest: Path) -> bool:
    """dest に保存する。存在しないものは False。それ以外の失敗は、欠落として扱わず止める。"""
    req = urllib.request.Request(url, headers={"User-Agent": "bench-select/1.0"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    tmp = dest.with_name(dest.name + ".part")
    try:
        with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
    except urllib.error.HTTPError as e:
        # GitHub の API は、存在しないコミットに 422、公開停止に 451 を返す
        if e.code in (404, 410, 422, 451):
            return False
        raise SystemExit(f"取得に失敗した（{e.code}）: {url}\n時間をおいて再実行すること")
    except OSError as e:
        raise SystemExit(f"取得に失敗した（{e}）: {url}")
    tmp.replace(dest)
    return True


class Cache:
    """URL ごとに 1 回だけ取得する。途中で止まっても、再実行で続きから始まる。"""

    def __init__(self, directory: Path):
        self.dir = directory
        directory.mkdir(parents=True, exist_ok=True)

    def get(self, url: str) -> Path | None:
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        path, missing = self.dir / key, self.dir / (key + ".missing")
        if path.exists():
            return path
        if missing.exists():
            return None
        time.sleep(0.1)
        if http_get(url, path):
            return path
        missing.touch()
        return None

    def get_json(self, url: str):
        p = self.get(url)
        return None if p is None else json.loads(p.read_text(encoding="utf-8"))


def pypi_meta(pkg: dict, cache: Cache) -> dict:
    base = f"https://pypi.org/pypi/{urllib.parse.quote(pkg['name'], safe='')}"
    index = cache.get_json(f"{base}/json")
    if index is None:
        return {"status": "not_found"}
    version = pkg["version"] or choose_vulnerable_version(
        index.get("releases") or {}, pkg["ranges"]
    )
    if version is None:
        return {"status": "no_version"}
    release = cache.get_json(f"{base}/{urllib.parse.quote(version, safe='')}/json")
    if release is None:
        return {"status": "not_found", "version": version}
    info, files = release["info"], release.get("urls") or []
    sdist = next((f for f in files if f.get("packagetype") == "sdist"), None)
    return {
        "status": "ok",
        "version": version,
        "license": info.get("license_expression") or info.get("license"),
        "requires_python": info.get("requires_python"),
        "filenames": [f["filename"] for f in files],
        "archive_url": sdist["url"] if sdist else None,
    }


def npm_meta(pkg: dict, cache: Cache) -> dict:
    name = urllib.parse.quote(pkg["name"], safe="@")
    index = cache.get_json(f"https://registry.npmjs.org/{name}")
    if index is None:
        return {"status": "not_found"}
    versions = index.get("versions") or {}
    version = pkg["version"] or choose_vulnerable_version(versions, pkg["ranges"])
    if version not in versions:
        return {"status": "no_version", "version": version}
    data = versions[version]
    lic, engines = data.get("license"), data.get("engines")
    return {
        "status": "ok",
        "version": version,
        "license": lic.get("type") if isinstance(lic, dict) else lic,
        "engines_node": engines.get("node") if isinstance(engines, dict) else None,
        "filenames": [],
        "archive_url": (data.get("dist") or {}).get("tarball"),
    }


# --------------------------------------------------------------------------
# 段
# --------------------------------------------------------------------------

def cmd_fetch(w: Work, args) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", args.secbench_commit or ""):
        raise SystemExit("--secbench-commit に 40 桁のコミットハッシュを指定すること")
    w.new_file("snapshot.json")  # 取得済みなら、取り直さずに止める
    raw = w.path / "raw"
    raw.mkdir(exist_ok=True)
    sources = {f"osv-{eco}.zip": OSV_BULK_URL.format(eco=eco) for eco in ECOSYSTEMS}
    sources["secbench.zip"] = SECBENCH_ZIP_URL.format(commit=args.secbench_commit)
    files = {}
    for name, url in sources.items():
        if not http_get(url, raw / name):
            raise SystemExit(f"取得元が見つからない: {url}")
        files[name] = {
            "url": url,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "sha256": sha256_file(raw / name),
        }
    w.save("snapshot", {"files": files, "secbench_commit": args.secbench_commit})


def cmd_normalize(w: Work, args) -> None:
    # 規則を直してやり直すときも同じスナップショットを使うので、版の一致は求めない
    snap = w.load("snapshot", same_commit=False)
    records = []
    for name, meta in sorted(snap["files"].items()):
        path = w.path / "raw" / name
        if sha256_file(path) != meta["sha256"]:
            raise SystemExit(f"{name} の sha256 が snapshot.json と一致しない")
        records += read_secbench_zip(path) if name == "secbench.zip" else read_osv_zip(path)
    # npm と PyPI の両方の一括データに入っている同じ ID も、ここで 1 件になる
    items, no_id = normalize(records)
    counts = {"records": len(records), "items": len(items), "no_cve_or_ghsa": no_id}
    w.save("normalize", {"counts": counts, "items": items})


def cmd_classify(w: Work, args) -> None:
    items = w.load("normalize")["items"]
    from_osv = [i for i in items if i["sources"] == ["osv"]]
    if from_osv and not any(i["cwes"] for i in from_osv):
        raise SystemExit("OSV から CWE が 1 件も取れない。OSV_CWE_PATHS が合っていない")
    kept, dropped = classify(items)
    w.save("classify", {"counts": {"kept": len(kept), **dropped}, "items": kept})


def cmd_fetch_pkg(w: Work, args) -> None:
    w.new_file(f"fetch_{args.what}.json")  # 取得を始める前に確かめる
    cache = Cache(w.path / "cache")
    out = {}
    if args.what == "meta":
        for it in w.load("classify")["items"]:
            pkg, meta = it["package"], {"status": "skipped"}
            commits = commit_api_urls(it["references"])
            # 層の判定に使うので、除外される項目でも修正コミットの日時は取る
            payloads = [cache.get_json(u) for u in commits]
            if pkg and _has_fixed(pkg) and commits:
                meta = (pypi_meta if pkg["ecosystem"] == "PyPI" else npm_meta)(pkg, cache)
            meta["fix_dates"] = [d for p in payloads if p for d in [committer_date(p)] if d]
            out[it["id"]] = meta
    else:
        metas = w.load("fetch_meta")["packages"]
        for it in w.load("exclude_meta")["items"]:
            url = metas[it["id"]].get("archive_url")
            path = cache.get(url) if url else None
            out[it["id"]] = (
                {"file": path.name, "sha256": sha256_file(path)} if path else None
            )
    w.save(f"fetch_{args.what}", {"packages": out})


def _split(items, reason_of) -> dict:
    kept, excluded = [], []
    for it in items:
        reason = reason_of(it)
        if reason:
            excluded.append({"id": it["id"], "reason": reason})
        else:
            kept.append(it)
    counts = {"input": len(items), "kept": len(kept), "excluded": len(excluded)}
    return {"counts": counts, "items": kept, "excluded": excluded}


def cmd_exclude_meta(w: Work, args) -> None:
    metas = w.load("fetch_meta")["packages"]
    items = w.load("classify")["items"]
    w.save("exclude_meta", _split(items, lambda i: meta_reason(i, metas[i["id"]])))


def cmd_exclude_pkg(w: Work, args) -> None:
    metas = w.load("fetch_meta")["packages"]
    archives = w.load("fetch_archive")["packages"]

    def reason_of(it):
        rec, info = archives[it["id"]], None
        if rec:
            path = w.path / "cache" / rec["file"]
            if sha256_file(path) != rec["sha256"]:
                raise SystemExit(f"{rec['file']} の sha256 が記録と一致しない")
            try:
                info = inspect_archive(path)
            except (tarfile.TarError, zipfile.BadZipFile, ValueError, EOFError):
                info = None  # 壊れていて判定できないものは「取得できない」に数える
        return pkg_reason(it["package"]["ecosystem"], metas[it["id"]]["filenames"], info)

    w.save("exclude_pkg", _split(w.load("exclude_meta")["items"], reason_of))


def cmd_stratify(w: Work, args) -> None:
    metas = w.load("fetch_meta")["packages"]
    # 除外の件数も層ごとに出すので、CWE で絞った後の全項目を分ける
    strata = {}
    for it in w.load("classify")["items"]:
        dates = item_dates(it, metas[it["id"]])
        d = earliest(dates)
        strata[it["id"]] = {
            "stratum": stratum_of(dates),
            "earliest": d.isoformat() if d else None,
        }
    kept = [i["id"] for i in w.load("exclude_pkg")["items"]]
    w.save("stratify", {"strata": strata, "kept": kept})


def cmd_order(w: Work, args) -> None:
    data = w.load("stratify")
    out = {}
    for s in ("post", "pre"):
        ids = [i for i in data["kept"] if data["strata"][i]["stratum"] == s]
        out[s] = [
            {"rank": n, "id": i, "key": order_key(i)}
            for n, i in enumerate(order_ids(ids), 1)
        ]
    w.save("order", {"prefix": ORDER_PREFIX, **out})


def build_report(norm: dict, cls: dict, strata: dict, stages: list) -> str:
    """stages は（除外の一覧, 理由の並び）のリスト。"""
    lines = [
        "# T3 の抽出結果",
        "",
        f"- 入口のレコード: {norm['records']}",
        f"- CVE も GHSA もないため除外: {norm['no_cve_or_ghsa']}",
        f"- 重複をまとめた後の項目: {norm['items']}",
        f"- CWE が付いていないため除外: {cls['no_cwe']}",
        f"- 対象外の CWE のため除外: {cls['other_cwe']}",
        "",
        "| 段 | カットオフ後層 | カットオフ前層 | 計 |",
        "|---|---:|---:|---:|",
    ]

    def row(label, ids):
        post = sum(strata[i]["stratum"] == "post" for i in ids)
        lines.append(f"| {label} | {post} | {len(ids) - post} | {len(ids)} |")

    remaining = set(strata)
    row("対象クラスの項目", remaining)
    for excluded, reasons in stages:
        for reason in reasons:
            ids = {e["id"] for e in excluded if e["reason"] == reason}
            row(f"除外: {reason}", ids)
            remaining -= ids
    row("残り（並べる対象）", remaining)
    return "\n".join(lines) + "\n"


def cmd_report(w: Work, args) -> None:
    text = build_report(
        w.load("normalize")["counts"],
        w.load("classify")["counts"],
        w.load("stratify")["strata"],
        [
            (w.load("exclude_meta")["excluded"], META_REASONS),
            (w.load("exclude_pkg")["excluded"], PKG_REASONS),
        ],
    )
    git = w.prov["git"]
    source = f"コミット {git['head']}" if git["available"] else f"なし（{git['reason']}）"
    out = w.new_file("report.md")
    out.write_text(
        f"{text}\n- 実行したコード: {source}\n"
        f"- `select.py` の sha256: {w.prov['script_sha256']}\n",
        encoding="utf-8",
    )


STAGES = {
    "fetch": cmd_fetch,
    "normalize": cmd_normalize,
    "classify": cmd_classify,
    "fetch_pkg": cmd_fetch_pkg,
    "exclude_meta": cmd_exclude_meta,
    "exclude_pkg": cmd_exclude_pkg,
    "stratify": cmd_stratify,
    "order": cmd_order,
    "report": cmd_report,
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
            s.add_argument("--secbench-commit", required=True)
        if name == "fetch_pkg":
            s.add_argument("--what", choices=("meta", "archive"), required=True)
    args = p.parse_args(argv)
    prov = provenance(__file__, args.work)
    if not prov["git"]["available"]:
        print("注意: git の情報がないまま実行する（出力に記録する）", file=sys.stderr)
    STAGES[args.stage](Work(args.work, prov), args)


if __name__ == "__main__":
    main()
