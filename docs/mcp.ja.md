# MCP サーバーの検査

[English](mcp.md) · **日本語** · [README に戻る](../README.ja.md)

MCP サーバーの設定には、エージェントが自動で動かすコマンドを書けます。このツールは設定ファイルを読むだけで、**サーバーの起動も、接続もしません**。

## 見る場所

| ツール | 端末（`host`） | リポジトリ（`scan`、`host --projects`） |
|---|---|---|
| Claude Code | `~/.claude.json` | `.mcp.json` |
| Claude Code のプラグイン | `.mcp.json`、`plugin.json` | 同じ（`plugin.json` は `scan` だけ） |
| Claude デスクトップアプリ | `claude_desktop_config.json` | ― |
| Codex CLI | `~/.codex/config.toml` | `.codex/config.toml` |
| Cursor | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| Gemini CLI | `~/.gemini/settings.json` | `.gemini/settings.json` |
| Gemini CLI の拡張 | `gemini-extension.json` | 同じ（`scan` だけ） |
| VS Code | ユーザー設定の `mcp.json` | `.vscode/mcp.json` |
| GitHub Copilot | `~/.copilot/mcp-config.json` | `.mcp.json` |
| opencode | `~/.config/opencode/opencode.json` | `opencode.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | ― |

`scan` は、下の階層にある設定も見ます。プラグインの `plugin.json` が別のファイルを指しているときは、そのファイルも読みます。

## 検査 ID

| ID | 重さ | 内容 |
|---|---|---|
| `ioc.package` | CRITICAL | 既知の悪性 npm / PyPI パッケージを動かしている |
| `mcp.hidden` | CRITICAL | `node -e` などに直接書いた、隠しコード |
| `mcp.sh.pipe` など | CRITICAL / WARN | 起動コマンドか `headersHelper` に危険なコマンドがある。種類は[危険なコマンド](checks.ja.md#危険なコマンド)を参照 |
| `mcp.present` | WARN | リポジトリに、起動コマンドつきの設定がある（`scan` のときだけ） |
| `mcp.trust` | WARN | Gemini CLI の `trust: true`。ツールを確認なしで実行する |
| `mcp.http` | WARN / INFO | 暗号化されない接続。家庭内や社内のアドレスは INFO、自分の端末は対象外 |
| `mcp.endpoint` | WARN | 相手を確かめにくい接続先。外部の IP アドレスを直接指すものと、ngrok や trycloudflare.com などの一時的な公開先 |
| `mcp.unpinned` | INFO | 版を固定していないパッケージ |
| `mcp.list` | INFO | サーバーの一覧 |

`mcp-remote` と `supergateway` は、引数に書かれた接続先も調べます。悪性の接続先だけを集めた公開の一覧は見つからなかったため、接続先の形で判断しています。確かな悪性ホストは `ioc.domain` で見つけます。

`headersHelper` は、Claude Code が接続のたびにシェルで動かすコマンドです。起動コマンドのないリモートのサーバーにも書けます。

起動コマンドが動かす手元のスクリプトも、[コードとファイル](checks.ja.md#コードとファイル)の検査にかけます。

## 引数を表示しない理由

引数、環境変数、URL のパスには、API キーが入っていることがあります。そのため結果には、サーバーの名前と、コマンド名かホスト名だけを出します。詳しい内容は設定ファイルを開いて確かめてください。

## 悪性パッケージの照合

[OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages)（Apache-2.0）から、名前に `mcp` を含む 206 件を収録しています。

- **npm と PyPI を区別します。** `uvx mcp-server-fetch` は公式ですが、`npx mcp-server-fetch` は公式をまねた悪性パッケージです。
- **乗っ取られた正規のパッケージは、悪性の版だけを検出します。** 版を固定していない場合は、`mcp.unpinned` として表示します。
- 通信しないため、一覧はツールの版を上げたときにだけ新しくなります。

## 版を固定する

`npx -y パッケージ名` は、起動のたびに最新版を取ってくることがあります。作者のアカウントが乗っ取られると、悪性の版がそのまま動きます。中身を確かめた版に固定すると、これを防げます。

```json
{
  "mcpServers": {
    "example": { "command": "npx", "args": ["-y", "example-mcp@1.2.3"] }
  }
}
```

## 見ていないもの

- サーバーが返すツールの説明文。設定に問題がなくても、説明文に悪意のある指示が入っていることがあります
- スクリプトがさらに読み込むファイル（`host` のとき。`scan` ではフォルダ全体を見ます）
- npm や PyPI から取ってくるパッケージの中身
- YAML で書く設定（Hermes など）と、エージェント定義（`.claude/agents/*.md`）に直接書いた MCP 設定
- 名前に `mcp` を含まない悪性パッケージ。[自分で足す](extending.ja.md#悪性の定義を足す)ことはできます
