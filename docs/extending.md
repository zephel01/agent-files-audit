# Extending, JSON and CI

**English** · [日本語](extending.ja.md) · [Back to README](../README.md)

## Add malicious entries

Pass a JSON file with `--ioc`. It works with `host` and `scan`, can be repeated, and adds to the built-in entries.

```json
{
  "campaigns": [
    { "name": "Blocklist", "sources": ["example/bad-skill", "bad.example"] }
  ],
  "file_sha256": { "<sha256>": "description" },
  "domains": ["bad.example"],
  "packages": {
    "npm:bad-mcp": { "id": "local-001", "versions": ["*"] },
    "pypi:other-mcp": { "id": "local-002", "versions": ["1.2.3", ">=2.0.0"] }
  }
}
```

```bash
agent-files-audit host --ioc my.json
```

Every key is optional.

| Key | Contents |
|---|---|
| `campaigns` | Sources, as `owner/repo` or a host name. Case is ignored |
| `file_sha256` | Hashes of malicious files |
| `decoy_sha256` | Hashes of files left behind after a run |
| `domains` | Host names to look for inside files |
| `source_warn_hosts` | Hosts reported as WARN when they are a source |
| `packages` | Packages of MCP servers, as `npm:name` or `pypi:name` in lower case. `versions` takes `"*"` (all), `">=2.0.0"` or exact versions |
| `windows_files`, `windows_dirs` | File names of Windows traces, and folders below LOCALAPPDATA |

## Add a tool or correct a location

Put a TOML file in `~/.config/agent-files-audit/profiles/`.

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

- `$HOME_DIR` is the value of the `home_env` variable if set, otherwise `home_default`. Both are optional.
- `[paths]` accepts `skills`, `instructions`, `agents`, `hooks`, `plugins`, `settings`, `mcp` and `locks`. `*` works too.
- **A profile with the same `name` as a built-in one replaces it completely.** To change one part, copy the [built-in profile](../src/agent_files_audit/profiles) first.
- `mcp` reads only JSON files with `mcpServers` or `servers`.

Check the result with `agent-files-audit list -v`.

## JSON output

```bash
agent-files-audit scan ./review --json > result.json
```

| Key | Contents |
|---|---|
| `verdict` | `CRITICAL`, `WARN`, `NO_FINDINGS` or `NOT_INSPECTED` |
| `findings[]` | `severity`, `check` (the ID), `title`, `detail`, `evidence`, `target` (location), `versions` (other plugin versions with the same result) |
| `coverage` | `inspected`, `data_files`, `uninspected` (what was skipped and why) |

`--json` always includes INFO findings and all evidence, even without `-v`. The wording of `title` and `detail` is in Japanese and may change, so match on `check` and `severity`.

## Use in CI

The exit code is 1 for WARN and 2 for CRITICAL. This example fails only on CRITICAL or an error.

```yaml
- uses: actions/setup-python@v6
  with:
    python-version: "3.13"
- run: pip install git+https://github.com/zephel01/agent-files-audit@v0.1.3
- run: agent-files-audit scan . || [ $? -eq 1 ]
  shell: bash
```
