# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/zephel01/agent-files-audit/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/zephel01/agent-files-audit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/zephel01/agent-files-audit/releases/tag/v0.1.0
