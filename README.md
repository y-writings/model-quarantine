# model-quarantine

Hugging Face のモデルを使う前に、形式・出どころ・chat template・
同梱コードを検査する。チェックを通っても「安全」とは言わない。
ハッシュ一致は、手元のファイルが HF 上のそのリビジョンと同一で
あることだけを示す。

コマンド名は未決。作業名は `mq`。変更するときは
`src/model_quarantine/names.py` の `CLI_NAME` と
`pyproject.toml` の `[project.scripts]` を揃える。

## できること（MVP）

- `pull` / `check` / `scan` / `approve`
- L0 形式と pickle、L1 リビジョン固定と SHA-256 照合と信頼リスト、
  L2 GGUF と template（gguf-radar）、L3 同梱 `.py` の列挙
- 隔離ディレクトリ、結果キャッシュ、1 画面の結果、
  `--json` と終了コード

mlx-d1 / comfyui-workflows への組み込みと `models.lock` は次フェーズ。
ライブラリ入口は `model_quarantine.check` /
`ensure_verified` / `lookup`。

## インストール

Nix flake:

```bash
nix build
nix run . -- check --help
```

Home Manager（dotfiles から flake input にする）:

```nix
programs.model-quarantine.enable = true;
```

開発用:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## 使い方

```bash
# 取得、隔離、検査。PASS（または理由付き承認）なら配置する
mq pull LiquidAI/d1-2B-MLX-8bit
mq pull LiquidAI/d1-2B-MLX-8bit@<40-char-commit> --dest ./models/d1

# 手元のディレクトリ、またはすでに落とした repo@rev
mq check ./models/d1 --repo LiquidAI/d1-2B-MLX-8bit --rev <commit>
mq check LiquidAI/d1-2B-MLX-8bit@<commit> --json

# HF キャッシュ、LM Studio、ComfyUI の models/ など
mq scan ~/.cache/huggingface/hub
mq scan /path/to/ComfyUI/models

# 上書き承認。理由は必須。理由なしの --force は無い
mq approve ./quarantine-or-model --reason "bundled loader reviewed"
```

判定は PASS / WARN / FAIL。FAIL はブロック。WARN は人が確認するまで
保留で、非対話ではブロック扱い。対話端末では差分や該当コードを出した
うえで、承認 / 拒否 / あとで を選べる。

終了コード:

| コード | 意味                         |
| ------ | ---------------------------- |
| 0      | PASS、または理由付き承認済み |
| 1      | FAIL                         |
| 2      | WARN / 未承認                |
| 3      | 未検査                       |
| 4      | ツール自体のエラー           |

JSON には repo、revision、ファイルごとの sha256、層ごとの判定、
理由、チェッカーのバージョンが入る。

## 置き場所

環境変数 `MQ_*` と XDG で変えられる。
Mac 間で許可リストは共有しない（ローカル状態）。

| 用途                    | 既定                                             |
| ----------------------- | ------------------------------------------------ |
| 隔離                    | `~/.cache/model-quarantine/quarantine/`          |
| 許可リスト / キャッシュ | `~/.local/state/model-quarantine/allowlist.json` |
| 信頼リストの追加        | `~/.config/model-quarantine/trust.json`          |

キャッシュは、判定が依存する入力がすべて同じときだけ返す。
対象は repo、revision、ファイル SHA-256、`--base` とその
ローカルファイル内容、有効な信頼リスト、チェッカーと
スキャナの版、そして HF とのハッシュ照合が完了していること。
オフラインで未照合の WARN は、オンラインに戻ると再検査する。
信頼リストやファイルが変われば再検査する。

## 信頼リスト

同梱リストは公式 org と、よく使われる変換者の出発点。
メンバーであることは出どころの分類であり、モデルが安全という
意味ではない。Home Manager の `extraPublishers` /
`extraConverters`、または上記の `trust.json` で足せる。

## 判定の読み方

- L0: 危険な pickle import は FAIL。
  pickle があるだけなら WARN（safetensors を勧める）
- L1: ハッシュ不一致は FAIL。信頼リスト外は WARN。
  署名検証は次フェーズ（今は情報表示のみ）
- L2: gguf-radar の MALICIOUS は FAIL。
  SUSPICIOUS や元モデルとの差分は WARN
- L3: 同梱 `.py` や `auto_map` は WARN。
  危険パターンがあっても最終判断は人

重みに埋め込まれたバックドアが無いことは、
このツールでは証明できない。
