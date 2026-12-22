<p align="center">
  <img src="docs/assets/banner.svg" alt="agent-files-audit — Check AI agent skills, hooks and settings without running them" width="100%">
</p>

<p align="center">
  <a href="https://github.com/zephel01/agent-files-audit/actions/workflows/ci.yml"><img src="https://github.com/zephel01/agent-files-audit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/zephel01/agent-files-audit/releases/latest"><img src="https://img.shields.io/github/v/release/zephel01/agent-files-audit?color=2563eb" alt="Release"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-34d399" alt="macOS | Linux | Windows">
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/dependencies-zero-22d3ee" alt="依存ゼロ">
  <img src="https://img.shields.io/badge/mode-read--only-a78bfa" alt="読み取り専用">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-fbbf24" alt="MIT License"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>日本語</b>
</p>

---

AI エージェント（Claude Code・Codex・Cursor・Hermes など）の**スキル、指示ファイル、フック、設定、MCP サーバー**を、実行せずに検査するコマンドラインツールです。

2026年12月、スキル配布サイト skills.sh に、情報を盗む偽スキルが約1万件並びました（[JFrog の報告](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)）。既知の名前だけでなく、**スキルの形の不自然さ**から見つけることを狙っています。

> [!IMPORTANT]
> 「検出なし」は安全の保証ではありません。配布元と SKILL.md は、自分の目で確かめてください。

## 目次

- [特徴](#特徴)
- [しくみ](#しくみ)
- [入れ方](#入れ方)
- [使い方](#使い方)
- [結果が出たら](#結果が出たら)
- [出力例](#出力例)
- [対応しているツール](#対応しているツール)
- [検査の内容](#検査の内容)
- [できないこと](#できないこと)
- [定義の追加](#定義の追加)
- [開発](#開発)
- [ライセンス](#ライセンス)

詳しい資料：[結果の見方と検査 ID](docs/checks.ja.md) · [MCP サーバーの検査](docs/mcp.ja.md) · [定義の追加、JSON、CI](docs/extending.ja.md)

## 特徴

- **入っているツールを自動で見つける**：リンクで入ったスキル、プラグインのキャッシュ、Git 管理下のファイルも見ます
- **読み取り専用**：検査対象を実行しません。通信も、ファイルの書き込みもしません
- **見ていないものを隠さない**：圧縮ファイルや大きすぎるファイルは「検査できず」に数え、判定を「要確認」にします
- **依存なし**：Python 3.11 以上の標準ライブラリだけで動きます

## しくみ

```mermaid
flowchart LR
    A["~/.claude<br/>~/.agents<br/>~/.codex …"] -->|"host"| C(["探す"])
    B["入れる前の<br/>リポジトリ"] -->|"scan"| C
    C --> D["スキルの構造<br/>隠しコード<br/>偽パッケージ"]
    C --> E["指示ファイル<br/>フック<br/>設定・MCP"]
    C --> F["配布元<br/>ハッシュ<br/>痕跡"]
    D --> G["検出なし<br/>要確認<br/>危険"]
    E --> G
    F --> G
```

## 入れ方

```bash
pipx install git+https://github.com/zephel01/agent-files-audit
# または: uv tool install git+https://github.com/zephel01/agent-files-audit

agent-files-audit --version
```

更新と削除：

```bash
pipx install --force git+https://github.com/zephel01/agent-files-audit   # 最新版にする
pipx uninstall agent-files-audit
```

`pipx needs uv>=...` と出たら、uv を更新するか `--backend pip` を付けてください。既知の悪性の一覧も、ツールの更新で新しくなります。

入れずに試す場合：

```bash
git clone https://github.com/zephel01/agent-files-audit && cd agent-files-audit
PYTHONPATH=src python3 -m agent_files_audit host
```

## 使い方

```bash
agent-files-audit list -v                 # 見つけたツールとスキル
agent-files-audit host                    # 端末に入っているものを全部検査
agent-files-audit host --projects ~/works # この下の Git リポジトリも見る
agent-files-audit scan ./review           # 入れる前のリポジトリを検査
```

`-v` で INFO と根拠の全件、`--json` で JSON を出します。`host --deep` は Windows の LOCALAPPDATA 全体から痕跡を探します。

| 判定 | 終了コード |
|---|---|
| 検出なし | 0 |
| 要確認（WARN、または検査できないものがある） | 1 |
| 検査対象なし（調べられるファイルが1件もない） | 1 |
| 危険（CRITICAL） | 2 |
| エラー | 3 |

大きなプラグインがいくつもあると、`host` は数分かかることがあります。

## 結果が出たら

- **危険（CRITICAL）**：入れる前なら入れない。入っているなら、使うのを止めて中身を確かめます。誤検知もありえます。
- **要確認（WARN）**：正規のものでも出ます。表示された場所を開き、配布元と用途を確かめます。
- **`host.trace`・`ioc.decoy`**：すでに感染した可能性が高い状態です。ネットワークから切り離し、別の安全な端末でパスワードを変更します。

確かめるときに、対象のスクリプトを動かさないでください。ID ごとの対処は[結果の見方と検査 ID](docs/checks.ja.md)にあります。

## 出力例

<p align="center">
  <img src="docs/assets/demo-scan.svg" alt="隠しコードを入れた無害なダミーを検査した結果" width="100%">
</p>

隠しコードの形だけをまねた、無害なダミーを検査したものです。

## 対応しているツール

どのツールも、スキルの置き場所を検査します。

| ツール | スキルのほかに見るもの |
|---|---|
| 共通（`~/.agents`） | AGENTS.md、`npx skills` の記録 |
| Claude Code | CLAUDE.md、agents、commands、hooks、プラグイン、settings、MCP サーバー |
| Codex CLI | AGENTS.md、prompts、hooks、プラグイン、config.toml、MCP サーバー |
| Cursor | rules、commands、hooks、MCP サーバー |
| Hermes Agent | SOUL.md、hooks、配布元の記録 |
| OpenClaw | AGENTS.md、SOUL.md、hooks |
| Gemini CLI / Antigravity | GEMINI.md、commands、extensions、settings、MCP サーバー |
| Grok | GROK.md、プラグイン |
| opencode | AGENTS.md、agent、command、プラグイン、opencode.json、MCP サーバー |
| Claude デスクトップアプリ | MCP サーバー |
| VS Code / GitHub Copilot | MCP サーバー、リポジトリの tasks.json |
| そのほか（Qwen・Kiro・Windsurf など） | ―（スキルだけ。Windsurf は MCP サーバーも） |

置き場所は公式ドキュメントと `npx skills` の対応一覧などから集めたもので、全部を実機で確かめたわけではありません。`agent-files-audit list -v` で確認し、違っていれば下の方法で直せます。

## 検査の内容

主なものです。全部の ID は[検査 ID の一覧](docs/checks.ja.md#検査-id)、MCP は[MCP サーバーの検査](docs/mcp.ja.md)にあります。

| ID | 重さ | 内容 |
|---|---|---|
| `code.hidden`<br>`code.hidden_split` | CRITICAL | 長い文字列を展開し、コードとして動かす。文字列の分割や、別ファイルへの分離にも対応 |
| `code.bundle` | WARN | 大きなまとめファイルに上の3つが揃っているが、つながりが見つからない。正規のものでも出る |
| `code.remote` | WARN | 通信と、文字列をコードとして動かす処理が同じファイルにある |
| `code.dynamic` | WARN<br>INFO | 展開して動かすが、中身が見つからない |
| `pkg.fake` | CRITICAL | 設定の JSON だけのはずの `@tsconfig/*` にコードがある |
| `pkg.bundled` | WARN | スキルに `node_modules` が同梱されている |
| `file.executable` | WARN | 実行ファイルが入っている |
| `ioc.*` | CRITICAL<br>WARN | 既知の配布元、ハッシュ、ホスト名。`ioc.decoy` はすでに実行された形跡 |
| `source.host` | WARN | surge.sh から配られたスキル |
| `instr.autorun` | INFO | すぐ、または作業の前にスクリプトを動かす指示 |
| `instr.inject` | WARN<br>INFO | 読み込んだ時点で確認なしに動く `` !`…` `` |
| `instr.invisible`<br>`instr.comment`<br>`instr.hide` | CRITICAL<br>〜 INFO | 見えない文字、コメント内の指示、ユーザーに隠す文 |
| `skill.allowed_tools`<br>`skill.hooks` | WARN<br>INFO | 確認なしのシェル実行、スキルが持つフック |
| `hook.*` | CRITICAL<br>〜 INFO | 自動で動くコマンドと、呼び出し先のスクリプト |
| `mcp.*` | CRITICAL<br>〜 INFO | MCP サーバーの起動コマンド、`headersHelper`、呼び出し先のスクリプト。`http://` の接続、相手を確かめにくい接続先、`trust = true`、版を固定していないパッケージ（INFO）も表示。引数・環境変数・URL のパスは表示しない |
| `ioc.package` | CRITICAL | 既知の悪性 npm / PyPI パッケージで動く MCP サーバー |
| `settings.autoapprove` | WARN | エージェントが確認なしでコマンドを動かす設定 |
| `cmd.*` | CRITICAL<br>〜 INFO | リバースシェル、エンコード済み PowerShell など。エンコード済みの PowerShell は中身を戻して表示し、危険な処理がなければ WARN。文書の中では1段下げる |
| `host.trace` | CRITICAL | `dxgibudget.exe` など、Windows に残る痕跡（WSL からも確認） |
| `coverage.partial` | WARN | 検査できなかったものがある |

「スクリプトを動かせ」という指示は正規のスキルにも普通にあるため、単独では INFO です。

## できないこと

- 圧縮ファイル、20MB を超えるファイル、種類の分からないバイナリの中身。5MB を超えるテキストは、1回の検査で合計 100MB まで調べ、残りは「検査できず」に数えます
- 高度な難読化、実行時にだけ組み立てられるコード
- 文章の意味だけで危険な指示を見分けること
- MCP サーバーが返すツールの説明文。サーバーは起動も接続もしません。手元のサーバーは、起動するスクリプトだけを検査します
- YAML で書く MCP 設定（Hermes など）と、名前に `mcp` を含まない悪性パッケージ
- このリポジトリ自身を「検出なし」にすること。IOC の定義とテストに検出対象の文字列が入っているため、`scan .` は「危険」になります
- 感染していないことの証明。Windows の痕跡は、既知のファイル名だけを見ています

## 定義の追加

- IOC：`--ioc my.json`
- ツール：`~/.config/agent-files-audit/profiles/*.toml`

書き方と、JSON 出力や CI での使い方は[定義の追加、JSON、CI](docs/extending.ja.md)にあります。

## 開発

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

テストに検体は使いません。隠しコードの中身は、文字を表示するだけの無害なものです。

ツールの探し方は [relic-backup](https://github.com/zephel01/relic-backup)、出力と危険パターンの一部は [hf-model-audit](https://github.com/zephel01/hf-model-audit) を元にしています。LeaderboardCoup の配布元一覧は JFrog Security Research の公開データです。悪性の MCP パッケージの一覧は [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages)（Apache-2.0）から作っています。更新は `tools/update_mcp_packages.py` で行います。

変更履歴: [CHANGELOG.md](CHANGELOG.md)

## ライセンス

[MIT](LICENSE)
