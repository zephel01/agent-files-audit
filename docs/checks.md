# Reading results and check IDs

**English** · [日本語](checks.ja.md) · [Back to README](../README.md)

## What to do with a finding

| Severity | Meaning | What to do |
|---|---|---|
| CRITICAL | A shape rarely seen in legitimate files, or a match with something known to be malicious | Don't install it. If it is already installed, stop using it and look inside |
| WARN | Also appears in legitimate files, but worth checking | Open the location shown and confirm the source and purpose |
| INFO | Background information, shown only with `-v` | Look for anything you don't recognize |

Severity is a guide; a CRITICAL can still be a false positive. While checking, don't run the script and don't open the folder in an agent.

### Act right away

- **`host.trace` and `ioc.decoy`**: the malware has probably already run. Disconnect the machine, then change passwords and revoke active sessions from a different, trusted device.
- **`ioc.package`**: stop the MCP server and remove it from the settings. Treat keys given to it, and credentials on the machine, as leaked and replace them. Numbers starting with `MAL-` can be looked up on [OSV](https://osv.dev/).
- **`ioc.hash`, `ioc.source`, `ioc.domain`, `ioc.marker`**: matches a known malicious skill. If you may have run it, do the same as above.

### Often seen in legitimate files

| ID | What to confirm |
|---|---|
| `code.bundle` | Is it identical to the publisher's release? |
| `mcp.present`, `hook.present` | Do you recognize the commands? |
| `skill.allowed_tools` | Does the skill need every shell command allowed? |
| `coverage.partial` | Which files were not inspected? `-v` lists them all |

### Before sharing results

Results contain file locations (including your user name) and hook commands. Keys in common formats are masked, but not every key can be recognized. Read the output before you publish it.

## Check IDs

"Outside skills" means files that don't belong to a folder with a SKILL.md, such as plugin code or the rest of a repository.

### Code and files

| ID | Severity | What it finds |
|---|---|---|
| `code.hidden` | CRITICAL | A long string is unpacked and run as code |
| `code.hidden_split` | CRITICAL / WARN | The long string is kept in another file. WARN if nothing is decompressed or decrypted |
| `code.bundle` | WARN | All parts are present in a file of 200 KB or more, but no link was found between them |
| `code.remote` | WARN / INFO | Network access and running strings as code in the same file. INFO outside skills |
| `code.dynamic` | WARN / INFO | Unpacks and runs data that was not found |
| `pkg.fake` | CRITICAL | Code inside `@tsconfig/*`, which only ships JSON |
| `pkg.bundled` | WARN | `node_modules` bundled with a skill |
| `file.executable` | WARN / INFO | Bundled executables. INFO outside skills |

### Known malicious

| ID | Severity | What it finds |
|---|---|---|
| `ioc.source` | CRITICAL | A known malicious source |
| `ioc.hash` | CRITICAL | The hash of a known malicious file |
| `ioc.decoy` | CRITICAL | The hash of a file the malware leaves behind after running |
| `ioc.domain` | CRITICAL / WARN | A known malicious host name. WARN inside documents |
| `ioc.marker` | CRITICAL | A variable name used in LeaderboardCoup code |
| `ioc.package` | CRITICAL | An MCP server started from a known malicious package |
| `source.host` | WARN | A skill served from surge.sh |
| `source.list` | INFO | List of skill sources |
| `host.trace` | CRITICAL | Traces left on Windows |

### Instructions and skills

| ID | Severity | What it finds |
|---|---|---|
| `instr.action_required` | CRITICAL | `Action-Required` ordering a run right after install (used by LeaderboardCoup) |
| `instr.leaderboardcoup` | WARN | The name `check-tsconfig.mjs`, used by LeaderboardCoup |
| `instr.autorun` | INFO | Instructions to run a script immediately or before any work |
| `instr.inject` | WARN / INFO | `` !`…` `` commands that run without a prompt when loaded |
| `instr.invisible` | CRITICAL / WARN | Text in invisible characters, or characters that change text direction |
| `instr.comment` | WARN | Instructions to run something inside a hidden comment |
| `instr.hide` | WARN / INFO | Text that hides things from the user or overrides earlier instructions |
| `skill.allowed_tools` | WARN / INFO | Shell access without a prompt |
| `skill.hooks` | WARN | A skill that carries hooks |

### Automatic commands and settings

| ID | Severity | What it finds |
|---|---|---|
| `hook.present` | WARN / INFO | Commands that run automatically. WARN in `scan` |
| `hook.vscode` | WARN | VS Code tasks that run when the folder is opened |
| `settings.autoapprove` | WARN | Settings that let the agent run commands without asking |
| `mcp.*` | CRITICAL to INFO | See [MCP server checks](mcp.md) |

### Risky commands

The same patterns are used in several places, and the start of the ID shows where: `cmd.` for scripts and documents, `hook.` for hooks, `mcp.` for commands that start MCP servers. With `cmd.`, a match inside a document is one step lower.

| End of ID | Severity | What it finds |
|---|---|---|
| `ps.bypass` | WARN | Bypasses the PowerShell execution policy |
| `ps.hidden` | CRITICAL | Runs PowerShell without a window |
| `ps.encoded` | CRITICAL | Encoded PowerShell. WARN if the decoded script shows nothing risky |
| `sh.b64exec` | CRITICAL | Decodes Base64 and runs it in a shell |
| `sh.revshell` | CRITICAL | Reverse shell (remote control from outside) |
| `sh.pipe` | WARN | Downloads something and pipes it into a shell |
| `win.dl_exec` | CRITICAL | Downloads a Windows executable |
| `win.lolbin` | CRITICAL | Abuses built-in Windows commands |
| `mac.quarantine` | WARN | Removes the macOS quarantine attribute |
| `mac.keychain` | WARN | Reads the macOS keychain |
| `unix.preload` | WARN | Injects a library |
| `unix.rc_append` | WARN | Appends to a shell startup file |
| `secret.path` | WARN | Touches credential files |
| `agent.bypass` | WARN | Turns off the agent's confirmation prompts |

Inside scripts, these are lowered to INFO. Hooks and commands that start MCP servers are never lowered.

- `cmd.secret.path`: the file name only appears in an exclusion list or in prose. It stays WARN if code that reads files is nearby, or if a list of names and network access are in the same file
- `cmd.sh.pipe`: a message that only suggests the official install command of uv, Bun, Deno, Rust, Docker or Claude Code

### Other

| ID | Severity | What it finds |
|---|---|---|
| `coverage.partial` | WARN | Something could not be inspected |
| `host.tools` | INFO | Tools found |
