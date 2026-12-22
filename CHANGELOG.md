# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.4] - 2026-12-23

### Added
- `mcp.endpoint`: MCP servers at a public IP address or a temporary address such as ngrok. Endpoints passed to `mcp-remote` and `supergateway` are checked too.
- Seven malicious hosts used by known malicious MCP packages.
- Documentation in English and Japanese: reading results and all check IDs, MCP server checks, and extending the tool, JSON output and CI. A test keeps the ID list complete.

### Fixed
- Commands, agents and rules placed as symlinks in your own tool folders were not inspected. Links inside a repository given to `scan` are still not followed.
- Known malicious hosts no longer match part of a longer name.

### Changed
- In scripts, credential file names that only appear in exclusion lists or prose, and hints that suggest a well-known install command, are INFO instead of WARN.
- Uninspected WebAssembly and Python bytecode files are named as such.
- Faster on large bundles: network calls are searched only in files that also run strings as code.

## [0.1.3] - 2026-12-22

### Added
- MCP servers are now checked, not only listed: start commands, `headersHelper`, the scripts they call, `http://` connections, Gemini CLI's `trust`, and packages without a fixed version. Nothing is started or contacted.
- MCP servers started from known malicious npm / PyPI packages are CRITICAL (`ioc.package`). 206 names from OpenSSF Malicious Packages; for hijacked packages only the bad versions match.
- MCP settings are also read from Gemini CLI, VS Code, Claude Desktop, Windsurf, GitHub Copilot, and Claude Code / Gemini plugins.
- `--ioc` files accept `packages`.

### Fixed
- The MCP list could print credentials embedded in a server's URL or command. Only the command name or host is shown now.

## [0.1.2] - 2026-12-22

### Fixed
- Hidden code could be downgraded from CRITICAL to WARN by padding a file past 5 MB. Files up to 20 MB are now inspected.
- Known-bad hashes never matched files over 5 MB, because only the first 5 MB were hashed or the file was skipped. The whole file is now hashed, including files too large to inspect (up to 4 GB in total per run).

### Changed
- Text files over 5 MB are inspected up to 100 MB in total per run. The rest is reported as uninspected.
- Speed tests compare CPU time at two input sizes instead of elapsed time, so a busy CI runner no longer makes them fail.

## [0.1.1] - 2026-12-22

First run on a real Mac reported five CRITICAL findings. Four were confirmed as false positives; the fifth (large bundles shipped with Codex) was not verified.

### Fixed
- Word lists (such as environment variable names), long identifiers made of words (such as TypeScript diagnostic names) and charset tables are no longer counted as long encoded strings.
- "Do not tell the user to run X" is no longer reported as hiding something from the user.
- `runInContext` / `runInNewContext` count as code execution only when Node's `vm` module is used.
- Large bundles where a long string, decoding and execution are all present but not linked are now WARN (`code.bundle`) instead of CRITICAL. If the string reaches the decoder, the finding stays CRITICAL.
- A genuine `.DS_Store` no longer turns the verdict into WARN. The name alone is not trusted.
- Nothing to inspect is reported as `NOT_INSPECTED` (exit code 1) instead of "no findings".

### Changed
- Encoded PowerShell is decoded and shown. It is WARN when the decoded script has no known risky operation, and CRITICAL otherwise or when it cannot be decoded.
- Identical findings from several versions of the same plugin are merged; JSON findings have a new `versions` field.

## [0.1.0] - 2026-12-22

### Added
- `list`, `host` and `scan` commands. Read-only, no dependencies, no network access, never runs what it inspects.
- Tool discovery from `profiles/*.toml` (approach taken from relic-backup), including shared `~/.agents`, plugin caches, symlinked skills and files tracked by Git.
- Checks for hidden code, fake or bundled packages, auto-run instructions, load-time commands, invisible text, broad `allowed-tools`, hooks, auto-approve settings, skill sources and Windows traces.
- IOCs for LeaderboardCoup: 521 sources from JFrog's public CSVs (as of 2026-12-22).

[Unreleased]: https://github.com/zephel01/agent-files-audit/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/zephel01/agent-files-audit/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/zephel01/agent-files-audit/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/zephel01/agent-files-audit/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/zephel01/agent-files-audit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/zephel01/agent-files-audit/releases/tag/v0.1.0
