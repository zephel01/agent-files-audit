# 定義の追加、JSON、CI

[English](extending.md) · **日本語** · [README に戻る](../README.ja.md)

## 悪性の定義を足す

`--ioc` で JSON を読み込みます。`host` と `scan` で使え、複数指定できます。内蔵の定義に追加されます。

```json
{
  "campaigns": [
    { "name": "社内の禁止リスト", "sources": ["example/bad-skill", "bad.example"] }
  ],
  "file_sha256": { "<sha256>": "説明" },
  "domains": ["bad.example"],
  "packages": {
    "npm:bad-mcp": { "id": "社内-001", "versions": ["*"] },
    "pypi:other-mcp": { "id": "社内-002", "versions": ["1.2.3", ">=2.0.0"] }
  }
}
```

```bash
agent-files-audit host --ioc my.json
```

すべての項目を省略できます。

| 項目 | 内容 |
|---|---|
| `campaigns` | 配布元。`owner/repo` かホスト名で書く。大文字と小文字は区別しない |
| `file_sha256` | 悪性ファイルのハッシュ |
| `decoy_sha256` | 実行後に残るファイルのハッシュ |
| `domains` | ホスト名。ファイルの中に含まれているかを見る |
| `source_warn_hosts` | 配布元として WARN にするホスト |
| `packages` | MCP サーバーのパッケージ。`npm:名前` か `pypi:名前`（小文字）で書く。`versions` は `"*"`（すべて）、`">=2.0.0"`、版の指定 |
| `windows_files`、`windows_dirs` | Windows の痕跡のファイル名と、LOCALAPPDATA の下のフォルダ |

## ツールを足す・場所を直す

`~/.config/agent-files-audit/profiles/` に TOML を置きます。

```toml
name = "mytool"
title = "My Tool"
home_env = "MYTOOL_HOME"
home_default = "~/.mytool"

[paths]
skills = ["$HOME_DIR/skills"]
instructions = ["$HOME_DIR/AGENTS.md"]
mcp = ["$HOME_DIR/mcp.json"]
```

- `$HOME_DIR` は、`home_env` の環境変数があればその値、なければ `home_default` になります。どちらも省略できます。
- `[paths]` に書けるのは `skills`、`instructions`、`agents`、`hooks`、`plugins`、`settings`、`mcp`、`locks` です。`*` も使えます。
- **`name` が内蔵のものと同じなら、丸ごと置き換わります。** 一部だけ直すときも、[内蔵の定義](../src/agent_files_audit/profiles)を写してから変えてください。
- `mcp` は、`mcpServers` か `servers` を持つ JSON だけを読めます。

足した後は `agent-files-audit list -v` で確かめます。

## JSON で受け取る

```bash
agent-files-audit scan ./review --json > result.json
```

| キー | 内容 |
|---|---|
| `verdict` | `CRITICAL`、`WARN`、`NO_FINDINGS`、`NOT_INSPECTED` |
| `findings[]` | `severity`、`check`（検査 ID）、`title`、`detail`、`evidence`、`target`（場所）、`versions`（結果が同じだった、プラグインのほかの版） |
| `coverage` | `inspected`、`data_files`、`uninspected`（検査できなかったものと理由） |

`--json` は `-v` がなくても、INFO と根拠の全件を含みます。`title` と `detail` の文章は変わることがあるので、条件には `check` と `severity` を使ってください。

## CI で使う

終了コードは、WARN で 1、CRITICAL で 2 です。CRITICAL とエラーのときだけ失敗させる例です。

```yaml
- uses: actions/setup-python@v6
  with:
    python-version: "3.13"
- run: pip install git+https://github.com/zephel01/agent-files-audit@v0.1.3
- run: agent-files-audit scan . || [ $? -eq 1 ]
  shell: bash
```
