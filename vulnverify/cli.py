"""コマンドライン。標準出力は結果の JSON だけに使い、案内とエラーは標準エラーに出す。"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, config, detect, doctor, ingest, llm, sandbox, verify
from . import schema as jsonschema
from . import units as unitlib
from .errors import LLMStop, ToolError
from .estimate import estimate
from .gateway import Gateway
from .report import (ExitCode, detection_report, empty_report, exit_code, scan_exit_code,
                     tool_info, with_ids)

BENCH_SUITES = ("t1", "t2v", "t3")


def _csv(text: str) -> list[str]:
    return [v.strip() for v in text.split(",") if v.strip()]


def _csv_of(*choices: str):
    def parse(text: str) -> list[str]:
        values = _csv(text)
        if not values or set(values) - set(choices):
            raise argparse.ArgumentTypeError(f"{text!r}({','.join(choices)} から選ぶ)")
        return values
    return parse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vulnverify", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"vulnverify {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # 既定値は config.DEFAULTS が持つ。ここでは「指定なし」を None のまま渡す
    d = config.DEFAULTS
    scan = sub.add_parser("scan", help="ソースコードをスキャンする", allow_abbrev=False)
    scan.add_argument("path", metavar="PATH", help="ローカルのディレクトリまたは単一ファイル")
    scan.add_argument("--config", metavar="FILE",
                      help=f"設定ファイル(既定: カレントディレクトリの {config.CONFIG_NAME})")
    scan.add_argument("--lang", help=f"auto または言語名(既定: {d['lang']})")
    scan.add_argument("--classes", type=_csv, metavar="LIST",
                      help=f"カンマ区切り(既定: {','.join(d['classes'])})")
    scan.add_argument("--include", action="append", metavar="GLOB",
                      help="対象をルートからの相対パスで絞り込む(複数指定可)")
    scan.add_argument("--include-tests", action="store_true", default=None,
                      help="テストディレクトリも対象にする")
    for name in ("max-candidates", "max-llm-calls", "max-calls-per-window", "max-calls-per-week"):
        scan.add_argument(f"--{name}", type=int, metavar="N",
                          help=f"既定: {d[name.replace('-', '_')]}")
    scan.add_argument("--budget-usd", type=float, metavar="USD",
                      help=f"API換算額の上限(既定: {d['budget_usd']})")
    scan.add_argument("--isolation", choices=config.CHOICES["isolation"])
    scan.add_argument("--allow-weak-isolation", action="store_true", default=None)
    scan.add_argument("--llm", choices=config.CHOICES["llm"])
    scan.add_argument("--model", help=f"検出段のモデル(既定: {d['model']})")
    scan.add_argument("--poc-model", help=f"PoC生成段のモデル(既定: {d['poc_model']})")
    scan.add_argument("--max-poc-attempts", type=int, metavar="N",
                      help=f"1候補あたりのPoC生成回数(既定: {d['max_poc_attempts']})")
    scan.add_argument("--effort", help=f"推論の深さ(既定: {d['effort']})")
    scan.add_argument("--cache-dir", metavar="DIR",
                      help=f"LLM の応答の記録の置き場所(既定: {d['cache_dir']})")
    scan.add_argument("--cache-mode", choices=config.CHOICES["cache_mode"])
    scan.add_argument("--resume", action="store_true",
                      help="途中で止まった実行の続き(記録があれば既定で再利用するので、省略できる)")
    scan.add_argument("--format", choices=config.CHOICES["format"])
    scan.add_argument("--out", metavar="FILE", help="結果の書き出し先(既定: 標準出力)")
    scan.add_argument("--no-verify", action="store_true", default=None, help="検出のみ")
    scan.add_argument("--dry-run", action="store_true",
                      help="呼び出し回数とAPI換算額の見込みだけを出す")
    scan.set_defaults(func=cmd_scan)

    doc = sub.add_parser("doctor", help="実行環境の自己診断(LLMを最大3回呼ぶ)",
                         allow_abbrev=False)
    doc.add_argument("--config", metavar="FILE",
                     help=f"設定ファイル(既定: カレントディレクトリの {config.CONFIG_NAME})")
    doc.add_argument("--model", help=f"検出段のモデル(既定: {d['model']})")
    doc.add_argument("--poc-model", help=f"PoC生成段のモデル(既定: {d['poc_model']})")
    doc.add_argument("--effort", help=f"推論の深さ(既定: {d['effort']})")
    doc.set_defaults(func=cmd_doctor)

    bench = sub.add_parser("bench", help="評価スイートの実行(未実装)", allow_abbrev=False)
    bench.add_argument("suite", choices=BENCH_SUITES)
    bench.add_argument("--replay", action="store_true")
    bench.add_argument("--baselines", type=_csv_of("semgrep"), default=[], metavar="LIST")
    bench.add_argument("--series", type=_csv_of("v0", "v1"), default=["v0", "v1"], metavar="LIST")
    bench.set_defaults(func=cmd_bench)
    return parser


def _note(message: str) -> None:
    print(f"vulnverify: {message}", file=sys.stderr)


def _emit(data: dict, out: str | None) -> None:
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    if out is None:
        sys.stdout.write(text)
        return
    try:
        Path(out).write_text(text, encoding="utf-8")
    except OSError as e:
        raise ToolError(f"結果を書き出せない: {out}: {e.strerror}") from e


def cmd_scan(args: argparse.Namespace) -> int:
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    t0 = time.monotonic()
    target = Path(args.path)

    path, warning = config.find_file(args.config, target, Path.cwd())
    if warning:
        _note(warning)
    file = config.load_file(path) if path else None
    settings = config.merge(vars(args), file)

    # 未実装の出力形式は、--dry-run でも黙って json にせずエラーにする
    if settings["format"] != "json":
        raise ToolError(f"--format {settings['format']} は未実装(json のみ)")

    inv = ingest.collect(target, lang=settings["lang"], include=settings["include"],
                         include_tests=settings["include_tests"])
    if inv.excluded_dirs:
        _note(f"除外したディレクトリ: {', '.join(inv.excluded_dirs)}")
    if inv.skipped_links:
        _note(f"辿らなかったシンボリックリンク: {', '.join(inv.skipped_links)}")
    if inv.other_files:
        _note(f"対象外にしたファイル: {inv.other_files}件")

    if args.dry_run:
        _emit({"tool": tool_info(), "dry_run": True, "estimate": estimate(inv, settings)}, args.out)
        return ExitCode.OK

    units = unitlib.build(inv)
    if not units:
        report = empty_report(settings, started_at=started_at, duration_s=time.monotonic() - t0)
        _emit(report, args.out)
        return exit_code(report)

    gateway = _gateway(settings, vars(args), file, target)
    result = detect.run(units, settings["classes"], gateway, _note)

    verified, isolation, reason, stopped = None, None, "", result.stopped
    # 候補0件なら隔離プローブも PoC生成も行わない
    if not settings["no_verify"] and result.findings:
        isolation, reason = sandbox.probe(settings["isolation"])
        if isolation is None:
            _note(f"隔離が使えないので検証しない(全候補を判定不能にする): {reason}")
        v = verify.run(with_ids(result.findings), {u.id: u for u in units}, inv, gateway,
                       settings, isolation, _note, reason)
        verified, stopped = v.items, stopped or v.stopped

    report = detection_report(settings, result, gateway, units=len(units),
                              started_at=started_at, duration_s=time.monotonic() - t0,
                              verified=verified, isolation=isolation, isolation_reason=reason)
    _emit(report, args.out)
    _summarize(report, stopped)
    return scan_exit_code(report, stopped)


def _gateway(settings: dict, cli: dict, file: dict | None, target: Path) -> Gateway:
    replay = "replay" in (settings["llm"], settings["cache_mode"])
    refresh = settings["cache_mode"] == "refresh"
    if replay and refresh:
        raise ToolError("--llm replay と --cache-mode refresh は同時に使えない")
    cache_dir, warning = config.cache_dir(cli, file, settings, target)
    if warning:
        _note(warning)
    backend = None
    if not replay:
        backend = llm.ClaudeCLI(effort=settings["effort"], system_prompt=detect.SYSTEM_PROMPT,
                                extra_allow=settings["env_extra_allow"])
        backend.version()
    return Gateway(
        backend, model=settings["model"], effort=settings["effort"],
        system_prompt=detect.SYSTEM_PROMPT, schema=jsonschema.load(detect.SCHEMA_NAME),
        # 過去の実行での呼び出しは数えていないので、時間枠の上限も1回の実行に当てる
        max_calls=min(settings[k] for k in
                      ("max_llm_calls", "max_calls_per_window", "max_calls_per_week")),
        budget_usd=settings["budget_usd"], cache_dir=cache_dir, refresh=refresh)


def _summarize(report: dict, stopped: LLMStop | None) -> None:
    summary, diagnostics = report["summary"], report["diagnostics"]
    if stopped:
        _note(f"途中で止めた({stopped.code}): {stopped}")
    if diagnostics["unanalyzed"]:
        _note(f"未解析: {summary['units']}単位のうち{len(diagnostics['unanalyzed'])}単位。"
              f"この部分に問題がないとは言えない")
    if report["findings"] and diagnostics["verification"] == "disabled":
        _note(f"未検証の候補: {len(report['findings'])}件。実行による検証をしていないので、"
              f"脆弱性とは限らない")
    elif report["findings"]:
        v = summary["verified"]
        _note(f"検証: 再現 {v['REPRODUCED']}件、再現せず {v['NOT_REPRODUCED']}件、"
              f"判定不能 {v['INCONCLUSIVE']}件、未検証 {summary['skipped_by_budget']}件")
        if v["NOT_REPRODUCED"]:
            _note("「再現せず」は、試した入力形状と変種では再現しなかったという意味で、"
                  "脆弱性がないことの証明ではない")
    elif not diagnostics["unanalyzed"]:
        _note("候補0件。脆弱性がないことの証明ではない")


def cmd_doctor(args: argparse.Namespace) -> int:
    path = Path(args.config) if args.config else Path.cwd() / config.CONFIG_NAME
    file = config.load_file(path) if args.config or path.is_file() else None
    result = doctor.run(config.merge(vars(args), file), _note)
    _emit({"tool": tool_info(), "doctor": result}, None)
    return ExitCode.OK if result["ok"] else ExitCode.TOOL_ERROR


def cmd_bench(args: argparse.Namespace) -> int:
    raise ToolError(f"bench は未実装。{args.suite} の評価は何も実行していない")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):      # UTF-8 でない端末でも落ちないようにする
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except ToolError as e:
        _note(f"エラー: {e}")
    except Exception as e:
        # 未捕捉の例外は Python の終了コード 1 になり「REPRODUCED あり」と区別できない
        _note(f"内部エラー: {type(e).__name__}: {e}")
    return int(ExitCode.TOOL_ERROR)
