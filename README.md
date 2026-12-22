<p align="center">
  <img src="docs/assets/banner.svg" alt="agent-files-audit — Check AI agent skills, hooks and settings without running them" width="100%">
</p>

<p align="center">
  <a href="https://github.com/zephel01/agent-files-audit/actions/workflows/ci.yml"><img src="https://github.com/zephel01/agent-files-audit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/zephel01/agent-files-audit/releases/latest"><img src="https://img.shields.io/github/v/release/zephel01/agent-files-audit?color=2563eb" alt="Release"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-34d399" alt="macOS | Linux | Windows">
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/dependencies-zero-22d3ee" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/mode-read--only-a78bfa" alt="Read-only">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-fbbf24" alt="MIT License"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.ja.md">日本語</a>
</p>

---

A read-only command-line audit for the **skills, instruction files, hooks, settings and MCP servers** of AI agents such as Claude Code, Codex, Cursor and Hermes. It never runs what it inspects.

In December 2026, about 10,000 fake skills carrying an infostealer were listed on skills.sh ([JFrog's report](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)). This tool checks known sources, but it mainly looks for **skills whose structure doesn't make sense**.

> [!IMPORTANT]
> "No findings" is not proof of safety. Check the source and read SKILL.md yourself. Messages are currently in Japanese only; check IDs and `--json` keys are in English.

## Contents

- [Highlights](#highlights)
- [How it works](#how-it-works)
- [Install](#install)
- [Quick start](#quick-start)
- [When something is found](#when-something-is-found)
- [Example output](#example-output)
- [Supported tools](#supported-tools)
- [Checks](#checks)
- [Limits](#limits)
- [Extending](#extending)
- [Development](#development)
- [License](#license)

More: [Reading results and check IDs](docs/checks.md) · [MCP server checks](docs/mcp.md) · [Extending, JSON and CI](docs/extending.md)

## Highlights

- **Finds installed tools by itself**, including symlinked skills, plugin caches and files tracked by Git
- **Read-only**: no execution, no network access, no writes
- **Reports what it could not inspect**: archives and oversized files are counted and turn the verdict into WARN
- **No dependencies**: Python 3.11+ standard library only

## How it works

```mermaid
flowchart LR
    A["~/.claude<br/>~/.agents<br/>~/.codex …"] -->|"host"| C(["Discover"])
    B["Repository<br/>to install"] -->|"scan"| C
    C --> D["Structure<br/>hidden code<br/>fake packages"]
    C --> E["Instructions<br/>hooks<br/>settings, MCP"]
    C --> F["Sources<br/>hashes<br/>traces"]
    D --> G["No findings<br/>WARN<br/>CRITICAL"]
    E --> G
    F --> G
```

## Install

```bash
pipx install git+https://github.com/zephel01/agent-files-audit
# or: uv tool install git+https://github.com/zephel01/agent-files-audit

agent-files-audit --version
```

Update and uninstall:

```bash
pipx install --force git+https://github.com/zephel01/agent-files-audit   # latest version
pipx uninstall agent-files-audit
```

If you see `pipx needs uv>=...`, update uv or add `--backend pip`. The lists of known malicious entries are updated with the tool.

Without installing:

```bash
git clone https://github.com/zephel01/agent-files-audit && cd agent-files-audit
PYTHONPATH=src python3 -m agent_files_audit host
```

## Quick start

```bash
agent-files-audit list -v                 # tools and skills found
agent-files-audit host                    # audit everything installed
agent-files-audit host --projects ~/works # include Git repositories below this folder
agent-files-audit scan ./review           # audit a repository before installing it
```

`-v` shows INFO findings and all evidence. `--json` prints JSON. `host --deep` searches all of LOCALAPPDATA on Windows.

Exit codes: `0` no findings, `1` WARN, partly uninspected or nothing to inspect, `2` CRITICAL, `3` error.

`host` can take several minutes when large plugins are installed.

## When something is found

- **CRITICAL**: don't install it. If it is already installed, stop using it and look inside. False positives are possible.
- **WARN**: also appears in legitimate files. Open the location shown and confirm the source and purpose.
- **`host.trace`, `ioc.decoy`**: the machine is probably already infected. Disconnect it and change passwords from a different, trusted device.

Don't run the script while checking. [Reading results and check IDs](docs/checks.md) explains what to do for each ID.

## Example output

<p align="center">
  <img src="docs/assets/demo-scan.svg" alt="Result of scanning a harmless dummy shaped like a hidden loader" width="100%">
</p>

This is a harmless dummy that only copies the shape of a hidden loader.

## Supported tools

Skill folders are audited for every tool.

| Tool | Reads besides skills |
|---|---|
| Shared (`~/.agents`) | AGENTS.md, the `npx skills` lock file |
| Claude Code | CLAUDE.md, agents, commands, hooks, plugins, settings, MCP servers |
| Codex CLI | AGENTS.md, prompts, hooks, plugins, config.toml, MCP servers |
| Cursor | rules, commands, hooks, MCP servers |
| Hermes Agent | SOUL.md, hooks, source records |
| OpenClaw | AGENTS.md, SOUL.md, hooks |
| Gemini CLI / Antigravity | GEMINI.md, commands, extensions, settings, MCP servers |
| Grok | GROK.md, plugins |
| opencode | AGENTS.md, agent, command, plugins, opencode.json, MCP servers |
| Claude Desktop | MCP servers |
| VS Code / GitHub Copilot | MCP servers, tasks.json in repositories |
| Others (Qwen, Kiro, Windsurf, …) | — (skills only; also MCP servers for Windsurf) |

Locations come from sources such as official docs and the `npx skills` agent list, and not all of them were verified on a real machine. Check with `agent-files-audit list -v` and correct them as described below.

## Checks

The main ones. See [all check IDs](docs/checks.md#check-ids) and [MCP server checks](docs/mcp.md).

| ID | Severity | What it finds |
|---|---|---|
| `code.hidden`<br>`code.hidden_split` | CRITICAL | A long string is unpacked and run as code, even when split or kept in another file |
| `code.bundle` | WARN | All three of the above in one large bundle, with no link found between them. Legitimate bundles trigger this too |
| `code.remote` | WARN | Network access and running strings as code in the same file |
| `code.dynamic` | WARN<br>INFO | Unpacks and runs data that is not in the folder |
| `pkg.fake` | CRITICAL | Code inside `@tsconfig/*`, which only ships JSON |
| `pkg.bundled` | WARN | `node_modules` bundled with a skill |
| `file.executable` | WARN | Bundled executables |
| `ioc.*` | CRITICAL<br>WARN | Known sources, hashes and hosts. `ioc.decoy` means the malware already ran |
| `source.host` | WARN | Skills served from surge.sh |
| `instr.autorun` | INFO | Instructions to run a script immediately or before any work |
| `instr.inject` | WARN<br>INFO | `` !`…` `` commands that run without a prompt when the skill loads |
| `instr.invisible`<br>`instr.comment`<br>`instr.hide` | CRITICAL<br>to INFO | Invisible text, instructions in comments, text that hides things from the user |
| `skill.allowed_tools`<br>`skill.hooks` | WARN<br>INFO | Unprompted shell access, hooks inside a skill |
| `hook.*` | CRITICAL<br>to INFO | Commands that run automatically, and the scripts they call |
| `mcp.*` | CRITICAL<br>to INFO | Commands that start MCP servers, including `headersHelper` and the scripts they call. Also `http://` servers, endpoints that are hard to identify, `trust = true` and packages without a fixed version (INFO). Arguments, environment variables and URL paths are never printed |
| `ioc.package` | CRITICAL | MCP servers started from known malicious npm / PyPI packages |
| `settings.autoapprove` | WARN | Settings that let the agent run commands without asking |
| `cmd.*` | CRITICAL<br>to INFO | Reverse shells, encoded PowerShell and similar. Encoded PowerShell is decoded and shown, and is WARN if nothing risky is found. One step lower inside documents |
| `host.trace` | CRITICAL | Files left on Windows, such as `dxgibudget.exe` (also checked from WSL) |
| `coverage.partial` | WARN | Something could not be inspected |

## Limits

It does not look inside archives, files over 20 MB or unknown binaries. Text files over 5 MB are inspected up to 100 MB in total per run; anything beyond that is reported as uninspected. It can miss heavy obfuscation, code assembled only at run time, and instructions that are dangerous only in meaning. MCP servers are neither started nor contacted, so tool descriptions they return are not checked; for a local server only the script it starts is inspected. MCP settings in YAML (such as Hermes) are not read. Known bad packages are limited to names containing `mcp`. Windows traces cover known file names only, so a clean result does not prove that a machine is uninfected.

Scanning this repository itself reports CRITICAL. That is expected: the IOC data and the tests contain the strings the tool looks for.

## Extending

- IOCs: `--ioc my.json`
- Tools: `~/.config/agent-files-audit/profiles/*.toml`

See [Extending, JSON and CI](docs/extending.md) for the formats, JSON output and use in CI.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

Tests use no malware samples. Discovery is based on [relic-backup](https://github.com/zephel01/relic-backup); output and some patterns come from [hf-model-audit](https://github.com/zephel01/hf-model-audit). The LeaderboardCoup source list is public data from JFrog Security Research. The list of malicious MCP packages comes from [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) (Apache-2.0); update it with `tools/update_mcp_packages.py`.

Changes: [CHANGELOG.md](CHANGELOG.md)

## License

[MIT](LICENSE)
