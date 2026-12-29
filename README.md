# ai-vuln-scanner
LLMが候補を挙げ、実行して証明できたものだけを脆弱性として報告するスキャナ

## 状態

開発中です。まだ脆弱性の検出はできません。

| 機能 | 状態 |
|------|------|
| `scan` の引数・設定・入力の列挙・出力の形 | 実装済み |
| `scan --dry-run`(呼び出し回数とAPI換算額の見込み) | 実装済み(係数は未校正) |
| PoCの静的チェック(Python / JavaScript) | 実装済み(`scan` には未接続) |
| 検出、PoC生成、隔離実行、判定 | 未実装 |
| `doctor`、`bench` | 未実装(終了コード2を返す) |

ソースファイルを含むディレクトリを `scan` すると、解析できないことを示して終了コード2で終わります。

## 使い方

Python 3.11以上が必要です。ほかの依存はありません。

```
python3 -m vulnverify scan <PATH> --dry-run
python3 -m vulnverify scan <PATH> --out result.json
python3 -m vulnverify scan --help
```

入力の上限は200ファイル、合計2MBです。超えたら止まるので、`--include 'src/*'` のように絞り込みます。`node_modules`、`vendor`、テストディレクトリなどは既定で除外し、ルートの外を指すシンボリックリンクは辿りません。

カレントディレクトリの `vulnverify.toml` を設定として読みます。コマンドラインの指定が優先です。スキャン対象の中にある設定ファイルは自動では読まないので、使う場合は `--config` で指定します。

```toml
[scan]
max_candidates = 10
max_llm_calls = 40
```

| 終了コード | 意味 |
|-----------|------|
| 0 | 再現した脆弱性なし(脆弱性がないことの証明ではない) |
| 1 | 再現した脆弱性あり |
| 2 | ツールエラー、未実装の機能 |
| 3 | 予算超過または利用上限で途中終了 |

## テスト

```
python3 -m unittest discover -s tests -t .
```
