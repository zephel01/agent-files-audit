# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-22

### Added
- `list`, `host` and `scan` commands. Read-only, no dependencies, no network access, never runs what it inspects.
- Tool discovery from `profiles/*.toml` (approach taken from relic-backup), including shared `~/.agents`, plugin caches, symlinked skills and files tracked by Git.
- Checks for hidden code, fake or bundled packages, auto-run instructions, load-time commands, invisible text, broad `allowed-tools`, hooks, auto-approve settings, skill sources and Windows traces.
- IOCs for LeaderboardCoup: 521 sources from JFrog's public CSVs (as of 2026-12-22).

[Unreleased]: https://github.com/zephel01/agent-files-audit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/zephel01/agent-files-audit/releases/tag/v0.1.0
