# MCP server checks

**English** · [日本語](mcp.ja.md) · [Back to README](../README.md)

MCP settings can hold commands that an agent runs automatically. This tool only reads the settings: it **never starts or contacts a server**.

## Where it looks

| Tool | Machine (`host`) | Repository (`scan`, `host --projects`) |
|---|---|---|
| Claude Code | `~/.claude.json` | `.mcp.json` |
| Claude Code plugins | `.mcp.json`, `plugin.json` | same (`plugin.json`: `scan` only) |
| Claude Desktop | `claude_desktop_config.json` | — |
| Codex CLI | `~/.codex/config.toml` | `.codex/config.toml` |
| Cursor | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| Gemini CLI | `~/.gemini/settings.json` | `.gemini/settings.json` |
| Gemini CLI extensions | `gemini-extension.json` | same (`scan` only) |
| VS Code | `mcp.json` in the user profile | `.vscode/mcp.json` |
| GitHub Copilot | `~/.copilot/mcp-config.json` | `.mcp.json` |
| opencode | `~/.config/opencode/opencode.json` | `opencode.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | — |

`scan` also covers settings in subfolders. If a plugin's `plugin.json` points to another file, that file is read too.

## Check IDs

| ID | Severity | What it finds |
|---|---|---|
| `ioc.package` | CRITICAL | Runs a known malicious npm / PyPI package |
| `mcp.hidden` | CRITICAL | Hidden code written directly into `node -e` and similar |
| `mcp.sh.pipe` etc. | CRITICAL / WARN | A risky command in the start command or `headersHelper`. See [risky commands](checks.md#risky-commands) |
| `mcp.present` | WARN | The repository has MCP settings with a start command (`scan` only) |
| `mcp.trust` | WARN | Gemini CLI's `trust: true`, which runs tools without asking |
| `mcp.http` | WARN / INFO | Unencrypted connection. INFO for private addresses; your own machine is ignored |
| `mcp.endpoint` | WARN | An endpoint whose owner is hard to identify: a public IP address, or a temporary address such as ngrok or trycloudflare.com |
| `mcp.unpinned` | INFO | A package without a fixed version |
| `mcp.list` | INFO | List of servers |

For `mcp-remote` and `supergateway`, the endpoint given as an argument is checked too. We found no public list of malicious MCP endpoints, so the check looks at the shape of the address. Confirmed malicious hosts are found by `ioc.domain`.

`headersHelper` is a command that Claude Code runs in a shell on every connection. Remote servers can have one even without a start command.

Local scripts started by a server also go through the [code and file](checks.md#code-and-files) checks.

## Why arguments are not shown

Arguments, environment variables and URL paths may contain API keys. Results show only the server name and the command or host name. Open the settings file for the details.

## Matching malicious packages

The tool ships 206 names containing `mcp`, taken from [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) (Apache-2.0).

- **npm and PyPI are kept apart.** `uvx mcp-server-fetch` is the official server; `npx mcp-server-fetch` is a malicious imitation.
- **For hijacked legitimate packages, only the bad versions match.** Without a fixed version they appear as `mcp.unpinned`.
- The tool makes no network requests, so the list changes only when you update the tool.

## Fix the version

`npx -y package` may fetch the latest version each time it starts. If the author's account is hijacked, the malicious version runs right away. Fixing a version you have reviewed prevents this.

```json
{
  "mcpServers": {
    "example": { "command": "npx", "args": ["-y", "example-mcp@1.2.3"] }
  }
}
```

## Not covered

- Tool descriptions returned by a server. They can carry malicious instructions even when the settings look fine
- Files that a script goes on to load (with `host`; `scan` covers the whole folder)
- The contents of packages fetched from npm or PyPI
- Settings in YAML (such as Hermes), and MCP settings written inside agent definitions (`.claude/agents/*.md`)
- Malicious packages without `mcp` in their name. You can [add your own](extending.md#add-malicious-entries)
