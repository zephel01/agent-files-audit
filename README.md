# agent-files-audit

[![ci](https://github.com/zephel01/agent-files-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/zephel01/agent-files-audit/actions/workflows/ci.yml)

**English** · [日本語](README.ja.md)

A read-only command-line audit for the **skills, instruction files, hooks and settings** of AI agents such as Claude Code, Codex, Cursor and Hermes. It never runs what it inspects.

In December 2026, about 9,100 fake skills carrying an infostealer were listed on skills.sh ([JFrog's report](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)). This tool checks known sources, but it mainly looks for **skills whose structure doesn't make sense**.

> [!IMPORTANT]
> "No findings" is not proof of safety. Check the source and read SKILL.md yourself. Messages are currently in Japanese only; check IDs and `--json` keys are in English.

## Features

- **Finds installed tools by itself**, including symlinked skills, plugin caches and files tracked by Git
- **Read-only**: no execution, no network access, no writes
- **Reports what it could not inspect**: archives and oversized files are counted and turn the verdict into WARN
- **No dependencies**: Python 3.11+ standard library only

## Usage

```bash
pipx install git+https://github.com/zephel01/agent-files-audit

agent-files-audit list -v                 # tools and skills found
agent-files-audit host                    # audit everything installed
agent-files-audit host --projects ~/works # include Git repositories below this folder
agent-files-audit scan ./review           # audit a repository before installing it
```

Without installing: `PYTHONPATH=src python3 -m agent_files_audit host`

`-v` shows INFO findings and all evidence. `--json` prints JSON. `host --deep` searches all of LOCALAPPDATA on Windows.

Exit codes: `0` no findings, `1` WARN or partly uninspected, `2` CRITICAL, `3` error.

## Checks

| ID | Severity | What it finds |
|---|---|---|
| `code.hidden` `code.hidden_split` | CRITICAL | A long string is unpacked and run as code, even when split or kept in another file |
| `code.remote` | WARN | Network access and running strings as code in the same file |
| `code.dynamic` | WARN / INFO | Unpacks and runs data that is not in the folder |
| `pkg.fake` | CRITICAL | Code inside `@tsconfig/*`, which only ships JSON |
| `pkg.bundled` | WARN | `node_modules` bundled with a skill |
| `file.executable` | WARN | Bundled executables |
| `ioc.*` | CRITICAL / WARN | Known sources, hashes and hosts. `ioc.decoy` means the malware already ran |
| `source.host` | WARN | Skills served from surge.sh |
| `instr.autorun` | INFO | Instructions to run a script immediately or before any work |
| `instr.inject` | WARN / INFO | `` !`…` `` commands that run without a prompt when the skill loads |
| `instr.invisible` `instr.comment` `instr.hide` | CRITICAL to INFO | Invisible text, instructions in comments, text that hides things from the user |
| `skill.allowed_tools` `skill.hooks` | WARN / INFO | Unprompted shell access, hooks inside a skill |
| `hook.*` | CRITICAL to INFO | Commands that run automatically, and the scripts they call |
| `settings.autoapprove` | WARN | Settings that let the agent run commands without asking |
| `cmd.*` | CRITICAL to INFO | Reverse shells, encoded PowerShell and similar. One step lower inside documents |
| `host.trace` | CRITICAL | Files left on Windows, such as `dxgibudget.exe` (also checked from WSL) |
| `coverage.partial` | WARN | Something could not be inspected |

## Limits

It does not look inside archives, files over 5 MB or unknown binaries. It can miss heavy obfuscation, code assembled only at run time, and instructions that are dangerous only in meaning. MCP servers are listed but not checked. Windows traces cover known file names only, so a clean result does not prove that a machine is uninfected.

Scanning this repository itself reports CRITICAL. That is expected: the IOC data and the tests contain the strings the tool looks for.

## Extending

- IOCs: `--ioc my.json`, same format as `src/agent_files_audit/data/ioc.json`
- Tools: `~/.config/agent-files-audit/profiles/*.toml`

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

Tests use no malware samples. Discovery is based on [relic-backup](https://github.com/zephel01/relic-backup); output and some patterns come from [hf-model-audit](https://github.com/zephel01/hf-model-audit). The LeaderboardCoup source list is public data from JFrog Security Research.

MIT License
