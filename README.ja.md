# agent-files-audit

[![ci](https://github.com/zephel01/agent-files-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/zephel01/agent-files-audit/actions/workflows/ci.yml)

[English](README.md) · **日本語**

AI エージェント（Claude Code・Codex・Cursor・Hermes など）の**スキル、指示ファイル、フック、設定**を、実行せずに検査するコマンドラインツールです。

2026年12月、スキル配布サイト skills.sh に、情報を盗む偽スキルが約9,100件並びました（[JFrog の報告](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)）。既知の名前だけでなく、**スキルの形の不自然さ**から見つけることを狙っています。

> [!IMPORTANT]
> 「検出なし」は安全の保証ではありません。配布元と SKILL.md は、自分の目で確かめてください。

## 特徴

- **入っているツールを自動で見つける**：リンクで入ったスキル、プラグインのキャッシュ、Git 管理下のファイルも見ます
- **読み取り専用**：検査対象を実行しません。通信も、ファイルの書き込みもしません
- **見ていないものを隠さない**：圧縮ファイルや大きすぎるファイルは「検査できず」に数え、判定を「要確認」にします
- **依存なし**：Python 3.11 以上の標準ライブラリだけで動きます

## 使い方

```bash
pipx install git+https://github.com/zephel01/agent-files-audit

agent-files-audit list -v                 # 見つけたツールとスキル
agent-files-audit host                    # 端末に入っているものを全部検査
agent-files-audit host --projects ~/works # この下の Git リポジトリも見る
agent-files-audit scan ./review           # 入れる前のリポジトリを検査
```

インストールしない場合は、このフォルダで `PYTHONPATH=src python3 -m agent_files_audit host` を実行します。

`-v` で INFO と根拠の全件、`--json` で JSON を出します。`host --deep` は Windows の LOCALAPPDATA 全体から痕跡を探します。

| 判定 | 終了コード |
|---|---|
| 検出なし | 0 |
| 要確認（WARN、または検査できないものがある） | 1 |
| 危険（CRITICAL） | 2 |
| エラー | 3 |

## 検査の内容

| ID | 重さ | 内容 |
|---|---|---|
| `code.hidden` `code.hidden_split` | CRITICAL | 長い文字列を展開し、コードとして動かす。文字列の分割や、別ファイルへの分離にも対応 |
| `code.remote` | WARN | 通信と、文字列をコードとして動かす処理が同じファイルにある |
| `code.dynamic` | WARN / INFO | 展開して動かすが、中身が見つからない |
| `pkg.fake` | CRITICAL | 設定の JSON だけのはずの `@tsconfig/*` にコードがある |
| `pkg.bundled` | WARN | スキルに `node_modules` が同梱されている |
| `file.executable` | WARN | 実行ファイルが入っている |
| `ioc.*` | CRITICAL / WARN | 既知の配布元、ハッシュ、ホスト名。`ioc.decoy` はすでに実行された形跡 |
| `source.host` | WARN | surge.sh から配られたスキル |
| `instr.autorun` | INFO | すぐ、または作業の前にスクリプトを動かす指示 |
| `instr.inject` | WARN / INFO | 読み込んだ時点で確認なしに動く `` !`…` `` |
| `instr.invisible` `instr.comment` `instr.hide` | CRITICAL〜INFO | 見えない文字、コメント内の指示、ユーザーに隠す文 |
| `skill.allowed_tools` `skill.hooks` | WARN / INFO | 確認なしのシェル実行、スキルが持つフック |
| `hook.*` | CRITICAL〜INFO | 自動で動くコマンドと、呼び出し先のスクリプト |
| `settings.autoapprove` | WARN | エージェントが確認なしでコマンドを動かす設定 |
| `cmd.*` | CRITICAL〜INFO | リバースシェル、エンコード済み PowerShell など。文書の中では1段下げる |
| `host.trace` | CRITICAL | `dxgibudget.exe` など、Windows に残る痕跡（WSL からも確認） |
| `coverage.partial` | WARN | 検査できなかったものがある |

「スクリプトを動かせ」という指示は正規のスキルにも普通にあるため、単独では INFO です。

## できないこと

- 圧縮ファイル、5MB を超えるファイル、種類の分からないバイナリの中身
- 高度な難読化、実行時にだけ組み立てられるコード
- 文章の意味だけで危険な指示を見分けること
- MCP サーバーの検査（一覧の表示だけ）
- このリポジトリ自身を「検出なし」にすること。IOC の定義とテストに検出対象の文字列が入っているため、`scan .` は「危険」になります
- 感染していないことの証明。Windows の痕跡は、既知のファイル名だけを見ています

## 追加の定義

- IOC：`--ioc my.json`（形式は `src/agent_files_audit/data/ioc.json` と同じ）
- ツール：`~/.config/agent-files-audit/profiles/*.toml`

## 開発

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

テストに検体は使いません。隠しコードの中身は、文字を表示するだけの無害なものです。

ツールの探し方は [relic-backup](https://github.com/zephel01/relic-backup)、出力と危険パターンの一部は [hf-model-audit](https://github.com/zephel01/hf-model-audit) を元にしています。LeaderboardCoup の配布元一覧は JFrog Security Research の公開データです。

MIT License
