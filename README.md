# model-quarantine

Hugging Face のモデルを、固定したリビジョンで取得してから使う。
チェックを通っても「安全」とは言わない。ハッシュ一致は、手元のファイルが
HF 上のそのリビジョンと同一であることだけを示す。

コマンド名は `mqur`。変更するときは
`src/model_quarantine/names.py` の `CLI_NAME` と
`pyproject.toml` の `[project.scripts]` を揃える。

## 前提

- 入力は `mqur pull <repo>@<40文字の commit sha>` だけ。rev を省略したときは
  HF API で現在の commit sha を一度だけ解決し、その値を記録する。
- ローカル path は受け付けない。
- ツールが新規の隔離ディレクトリへ通常ファイルとして取得する。
  HF cache も symlink も使わない。
- inventory の正は、そのリビジョンの HF API tree
  （path、size、lfs oid / blob oid）。
- 重みは safetensors と GGUF のみ。`.bin` / `.pt` / `.pth` / `.ckpt` / `.pkl`
  は即 FAIL。pickle の中身は見ない。

## 使い方

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"

mqur pull LiquidAI/example@0123456789abcdef0123456789abcdef01234567 --dest ./models/example
mqur pull LiquidAI/example --dest ./models/example
mqur approve <quarantine-id> --reason "bundled loader reviewed"
```

PASS のときだけ `--dest` へ移す。`--dest` は存在しないか空でなければならない。
移動の直前にハッシュを再確認する。WARN と FAIL は隔離に残り、何も配置しない。

`approve` は理由が必須。`--force` は無い。WARN を承認すると、記録した dest へ配置する。
FAIL は承認できない。承認記録には理由、時刻、repo、rev、inventory のハッシュ一覧が入る。

## 検査

- L0: inventory 外のファイル、symlink、隔離ディレクトリ外への path、pickle、
  safetensors / GGUF 以外の重みは FAIL
- L1: 各ファイルを inventory の oid と照合する。LFS は SHA-256、それ以外は
  git blob oid。不一致は FAIL。信頼リスト外の配布元は WARN
- L2: GGUF は gguf-radar。MALICIOUS は FAIL、SUSPICIOUS は WARN。
  safetensors 側の chat template があれば存在を報告し、gguf-radar の
  template 検査が指摘したときだけ判定を上げる。`--base` 比較はしない
- L3: `.py` または config の `auto_map` があれば WARN。静的パターン解析はしない

信頼リストは `src/model_quarantine/data/trust.json`。
macOS と Linux では `$HOME/.config/yororaji/model-quarantine/trust.json` の
`publishers` と `converters` で追加、`trusted` で全体を置き換えられる。
載っていることは出どころの分類であり、安全の意味ではない。

### 既存の信頼リストを移す

更新後、最初の `mqur pull` または `mqur approve` の前に、リポジトリのルートで実行する。
旧ファイル `$HOME/.config/model-quarantine/trust.json` は自動では読まない。
移行前は同梱リストだけが使われ、以前の `trusted` による除外も効かなくなる。

```bash
mise run migrate-trust
```

同じファイルシステム上の通常ファイルを内容・権限を保って移す。
移動元がなければ再実行しても何も変わらない。両方にある場合は上書きせず停止する。
内容を比較して必要な設定を新しい方にまとめ、旧ファイルを別名で保管する。

`MQ_TRUST_FILE`、`MQ_CONFIG_HOME`、`XDG_CONFIG_HOME` は信頼リストの場所に影響しない。
以前これらで別の場所を指定していた場合は、移行タスクの対象外なので、
そのファイルを上記の新しい場所に手動で移す。移動先に既にある場合は先に内容を比較する。

旧版に戻す場合は、コードを戻す前に次を実行して旧パスに戻す。

```bash
mise run migrate-trust -- --rollback
```

## 出力と終了コード

画面には層ごとに PASS / WARN / FAIL を 1 行で出す。`--json` もある。

| コード | 意味 |
| ------ | ---- |
| 0 | PASS、または理由付き承認のあと配置できた |
| 1 | FAIL |
| 2 | WARN / 未承認 |
| 3 | quarantine id が見つからない |
| 4 | ツール自体のエラー |

## 置き場所

隔離は `~/.cache/model-quarantine/quarantine/<id>/`。
`MQ_QUARANTINE_DIR` または `--quarantine-dir` で変えられる。

## この版に含めないもの

既存ディレクトリの `check` / `scan`、結果キャッシュ、オフライン、
`--base` 比較、pickle scan、通知、L4、Nix / Home Manager 配布。
