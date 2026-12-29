"""コマンドライン。標準出力は結果の JSON だけに使い、案内とエラーは標準エラーに出す。"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, config, ingest
from .errors import ToolError
from .estimate import estimate
from .report import ExitCode, empty_report, exit_code, tool_info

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
    scan.add_argument("--model", help=f"完全なモデル名(既定: {d['model']})")
    scan.add_argument("--effort")
    scan.add_argument("--cache-dir", metavar="DIR")
    scan.add_argument("--cache-mode", choices=config.CHOICES["cache_mode"])
    scan.add_argument("--resume", action="store_true")
    scan.add_argument("--format", choices=config.CHOICES["format"])
    scan.add_argument("--out", metavar="FILE", help="結果の書き出し先(既定: 標準出力)")
    scan.add_argument("--no-verify", action="store_true", default=None, help="検出のみ")
    scan.add_argument("--dry-run", action="store_true",
                      help="呼び出し回数とAPI換算額の見込みだけを出す")
    scan.set_defaults(func=cmd_scan)

    doctor = sub.add_parser("doctor", help="実行環境の自己診断(未実装)", allow_abbrev=False)
    doctor.set_defaults(func=cmd_doctor)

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
    settings = config.merge(vars(args), config.load_file(path) if path else None)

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

    if settings["format"] != "json":
        raise ToolError(f"--format {settings['format']} は未実装(json のみ)")
    if inv.files:
        # 解析していないのに「候補0」のレポートを出すと、問題なしと読まれる
        raise ToolError(
            f"検出段は未実装のため、{len(inv.files)}件のソースファイルを解析できない。"
            f"見積もりだけなら --dry-run を使う"
        )
    report = empty_report(settings, started_at=started_at, duration_s=time.monotonic() - t0)
    _emit(report, args.out)
    return exit_code(report)


def cmd_doctor(args: argparse.Namespace) -> int:
    raise ToolError("doctor は未実装。環境の診断は何も行っていない")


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
