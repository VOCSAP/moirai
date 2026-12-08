# Installing moira

Version française : [INSTALL.fr.md](INSTALL.fr.md)

Audience: the operator of a Windows machine who wants to wire `moira` to Claude Code. The right model and the decisions are in [`docs/plan.md`](docs/plan.md) (in French); this document does not repeat them.

This guide describes the wiring as the code accepts it today. Read the plan again before enabling it on a real workstation.

## 1. Install

Platform: Windows only, x64 and ARM64. From WSL, use the Windows executable.

### Prebuilt binary

Each GitHub Release carries two archives, `moira-<version>-x86_64-pc-windows-msvc.zip` (x64) and `moira-<version>-aarch64-pc-windows-msvc.zip` (ARM64), each with a `.sha256` file. Download the one for your machine and its `.sha256`, check the hash, unzip it and put `moira.exe` in a folder that is on the `PATH`:

```powershell
Get-FileHash .\moira-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

The hash must match the content of the `.sha256` file.

### Build from source

Prerequisite: Rust 1.89 or later (cargo) on Windows.

```bash
cargo build --release          # produces target/release/moira.exe
cargo install --path .         # copies moira.exe to ~/.cargo/bin
```

Check that the binary is on the `PATH` and prints its version (`moira --version` or `moira version`):

```bash
moira --version
moira paths
```

The command prints `build=`, `hooks=`, `config=` and `db=`. An installed binary must print `build=default` and `hooks=none`. Never install a binary built with the `test-hooks` feature: it redirects the data folder, the clock and the trash, and is for tests only ([`CLAUDE.md`](CLAUDE.md), in French).

### Data folders

| Folder | Content |
|---|---|
| `%APPDATA%\moira` | `config.toml` (your configuration), `state` (state file, including the `policy=` line of the accepted configuration) |
| `%LOCALAPPDATA%\moira` | `moira.db` (rights, revocations, rights journal, `moira rm` refusal journal), `windows.db` (Pre/Post windows, opened by `moira hook` only) |

`moira paths` gives the real paths of `config.toml` and `moira.db`. `windows.db` is in the same folder as `moira.db` (deduced from `src/paths.rs` and `src/windows.rs`). The role of `state` is described in the plan § 5.1.

## 2. First start and reserved commands

On a new machine, `moira config check` answers `MOIRA-E-DB: no moira database yet`: run `moira db init` once, from an operator console. Later, `moira db init` recreates a missing database and loses the rights, scopes and revocations it held.

After installing a binary whose database schema is newer, the database stays at the previous schema until something writes to it. The hook migrates it at the first Post that observes a write; until then the Pre of a call that announces a move is refused, and the message names the remedy. `moira db migrate` upgrades it at once, does nothing on a current database, refuses a newer one, and is allowed from a tool call.

Commands reserved to the operator: `grant`, `forget`, `config accept`, `db init`, `clock reset`, `trash restore`, `trash adopt`. They display a random code on the console and act only if you type it back and then pass a Windows Hello check (PIN or biometrics, shown by Windows itself); a wrong code is refused before any Hello prompt. The configuration page asks the same two things when you accept: the code shown in the moira window, typed into the page, then the Windows Hello check over that window. They are refused from a Claude Code tool call. A Windows Hello PIN must be set up for your account (Settings > Accounts > Sign-in options); without one the command is refused with `MOIRA-E-NOT-CONFIRMED` and nothing is done.

Run them from Windows Terminal. Under Git Bash (mintty), a native program has no visible Windows console: prefix with `winpty`. Never run them from a Claude Code tool call: the console is hidden there and the command fails after 120 s (plan, "Known limits", confirmation by retyped code).

Allowed from a tool call: `ls` (also `ls --size`, which walks each folder holding a right under a time budget), `trash ls`, `purge`, `config check`, `config ui`, `config ui --stop`, `hook`, `doctor`, as well as `rm`, `mktemp`, `paths` and `version`.

## 3. `config.toml`

Without a file, the built-in table applies:

```toml
schema = 1

[[location]]
path = "%USERPROFILE%"
mode = "protected"
applies = "self"

[[location]]
path = "~/.claude"
mode = "protected"
applies = "self"

[[location]]
path = "%TEMP%/claude"
mode = "protected"
applies = "tree"

[[location]]
path = "%TEMP%"
mode = "touched"
trash = "none"

[[location]]
path = "~/.agent-scratch"
mode = "touched"
trash = "none"

[default]
mode = "created"
trash = "72h"
```

Keys of a `[[location]]`: `path`, `mode`, `applies`, `trash`. An unknown key makes the configuration invalid.

Two locations on one physical folder are refused, whatever their spelling (a variable, a junction, a link) and their modes: the refusal names both entries with their position in the file. In `moira config ui`, such a file opens editable with a "Configuration inconsistency" banner ("Incohérence de configuration" in French) and the two rows in red; the banner follows your edits and saving stays disabled until one of the two rows is fixed or removed.

- `mode`: `protected` (no right, never deleted), `touched` (right granted on an observed creation or modification), `created` (right granted on a creation only). Detail: plan § 5.1.
- `applies`: `self` or `tree`. For `touched` and `created`, the scope is always the subtree.
- `trash`: `none` (direct delete) or a retention time in the trash, in hours or days (`72h`, `3d`), at most 365 days.
- `[default]`: `mode` and `trash`, both required.

`[rights]` table, optional:

```toml
[rights]
duration = "24h"      # from 1h to 30d
renew_grant = false   # true: an observed write also extends the rights of `grant`
```

These two settings never go through an environment variable.

Example: protect the folder of a personal tool, itself and all its content.

```toml
[[location]]
path = "~/.my-tool"
mode = "protected"
applies = "tree"
```

Add it after the existing locations. The order matters and is part of the locked content.

### Check and accept

```bash
moira config check       # content state: accepted, changed or not yet recorded
moira config ui          # local, temporary configuration page
moira config ui --stop   # stops the page
moira config accept      # reserved to the operator
```

The content of the configuration is locked: any change of mode, `trash`, `applies`, locations, `[default]` or `[rights]` is refused (`MOIRA-E-CONFIG`) until you run `moira config accept` from an operator terminal. `config check` exits with code 1 for content that is modified or was never accepted.

After a save in `moira config ui`, moira refuses `rm` and `mktemp` and the hook grants nothing until `moira config accept` has been run on a console: do it right after the save. The page can also accept: its "Accept from this page" button opens a moira window on the desktop that shows the code (never the browser), which you type into the page within 120 seconds, one attempt per code. After 3 wrong or expired codes the page stops offering it, even after a restart, until `moira config accept` is run at a console. It is refused when the page was started from a Claude Code tool call: start `moira config ui` from a terminal.

The page follows the browser language (French or English, English otherwise), with a language switch at the top of the page; the choice lasts for the tab and is never written to the address or to `config.toml`.

## 4. Wire the hooks in Claude Code

The binary and the moira plugin go together: the binary does the work, the plugin ([VOCSAP/moirai-plug-in](https://github.com/VOCSAP/moirai-plug-in), checked out here as the `plugin/` submodule) declares the hooks that call it. Wire them with the plugin or by hand in `settings.json`: one or the other.

The code accepts ten events (`EVENTS` in `src/observe.rs`): `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PostToolBatch`, `Stop`, `SubagentStop`, `UserPromptSubmit`, `SessionEnd`, `SessionStart`, `SubagentStart`. Any other name is rejected. `tests/plugin.rs` fails when the plugin's `hooks.json` covers other events than these.

`SessionStart` and `SubagentStart` observe nothing: at the start of every session (startup, resume, `/clear`, compaction) and of every subagent, they tell the agent to point `TEMP`, `TMP` and `TMPDIR` at a `moira mktemp` folder before running a command whose child processes create temporary folders (tests, builds, installs): moira does not see those creations and `moira rm` would refuse them. They are the only two events whose hook writes to stdout.

### With the plugin

In Claude Code:

```
/plugin marketplace add VOCSAP/moirai-plug-in
/plugin install moira@moirai
/reload-plugins
```

`/reload-plugins` loads a newly installed plugin without restarting the session.

Update, after a `cargo install` of a version that changes the events: `/plugin marketplace update moirai`, then `/plugin update moira@moirai` if the new version is not picked up by itself, then `/reload-plugins`. The binary and the plugin are updated together: `moira doctor` reports incomplete hooks until the plugin has followed.

The plugin sets `"onFailure": "block"` on `PreToolUse` only. Measured: with `moira.exe` missing or broken, every Write, Edit, MultiEdit, NotebookEdit, Bash and PowerShell call is refused with `PreToolUse:<Tool> hook error: [moira hook PreToolUse]: failed; blocking because onFailure is "block"`, until the binary is fixed. The nine other events stay non-blocking.

A plugin cannot ship `permissions.deny` rules nor auto-mode rules: the deny rules (section 5) and the auto-mode `soft_deny` exception that names `moira rm` as the route for recursive deletes stay manual, optional steps in your own `settings.json`.

The repository of the plugin is private, like this one for now: cloning with `git clone --recurse-submodules` needs access to both. In a clone made without it, run `git submodule update --init`.

### By hand, in `settings.json`

Instead of the plugin, put the entries below in `settings.json`.

Matcher of the three tool events (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`): `Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell`. The other seven have an empty matcher (`""`).

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "PreToolUse"], "timeout": 5, "onFailure": "block" } ] }
    ],
    "PostToolUse": [
      { "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "PostToolUse"], "timeout": 5 } ] }
    ],
    "PostToolUseFailure": [
      { "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "PostToolUseFailure"], "timeout": 5 } ] }
    ],
    "PostToolBatch": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "PostToolBatch"], "timeout": 5 } ] }
    ],
    "Stop": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "Stop"], "timeout": 5 } ] }
    ],
    "SubagentStop": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "SubagentStop"], "timeout": 5 } ] }
    ],
    "UserPromptSubmit": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "UserPromptSubmit"], "timeout": 5 } ] }
    ],
    "SessionEnd": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "SessionEnd"], "timeout": 5 } ] }
    ],
    "SessionStart": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "SessionStart"], "timeout": 5 } ] }
    ],
    "SubagentStart": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "SubagentStart"], "timeout": 5 } ] }
    ]
  }
}
```

Good to know:

- **Short command line.** The agent sees the hook's command line in front of every refusal reason (`PreToolUse:Bash hook error: [<command>]: <reason>`, measured in [`docs/probes.md`](docs/probes.md) § 11). Keep `moira hook <event>`, with no absolute path and no extra argument.
- **Command form.** Claude Code's `settings.json` accepts the exec form (`"command": "moira", "args": ["hook", "PreToolUse"]`), measured on an installation in service; this is the example above. The string form `"command": "moira hook PreToolUse"` remains an alternative.
- **`timeout`.** In seconds. 5 is enough: the hook works within a budget of 500 ms per call (`CALL_BUDGET`, `src/observe.rs`).
- **What `PreToolUse` refuses**, with code 2, reason on stderr (plan § 11, lot 3a and § 7.2): a recursive delete (`rm -r`, `rmdir /s`, `Remove-Item -Recurse`, `find -delete`, `robocopy /MIR` or `/PURGE`), with a message that points to `moira rm`; a reserved subcommand typed as a command; a write or a move under the configuration or database folder; an announced move whose revocation mark cannot be written, or whose destination is unreadable while a right could be touched.
- **Everything else exits with code 0 and writes nothing on stdout.** An unknown event or an unreadable payload never blocks the call.

### Check the wiring

At the end of the installation, and after every upgrade of the binary or of the plugin, run:

```bash
moira doctor
```

It prints one line per check (`ok`, `warn` or `fail`) and exits with code 1 when one fails. It writes nothing, and may run from a tool call. It reports a `test-hooks` build, a `moira.exe` on `PATH` that is not the running one, a missing or unmigrated database, a configuration that is invalid or not accepted, hooks that are missing, incomplete or declared twice (plugin and `settings.json`), `permissions.deny` rules for the reserved subcommands that are missing (a warning, they are optional), and a configuration page server still running an older `moira.exe` (it blocks `cargo install`; stop it with `moira config ui --stop`). `moira doctor --json` gives the same result as an array of `{check, status, detail}`.

## 5. Existing delete guard or deny rules

Keep them. `moira hook` does not replace them (plan § 4: the guard can only be removed once its refusals are taken over by another component). Make their refusal message point to `moira rm <path>`, the only recursive delete route that moira allows.

Measured (Claude Code 2.1.314, probe in headless mode): when a `PreToolUse` hook refuses a call (code 2, or JSON `permissionDecision` set to `deny`) and a `permissions.deny` rule such as `Bash(rm -rf:*)` targets the same call, the agent sees only the hook's reason, never the generic text of the rule. Existing deny rules can therefore stay. With code 2, the reason is shown after the hook's command line, in square brackets: hence the short command line (§ 4).

## 6. Suggested paragraph for your `CLAUDE.md`

```markdown
## Deletion and scratch folders

- Delete a folder recursively only with `moira rm <dir>`, run by yourself. Never `rm -rf`, `rmdir /s` or `Remove-Item -Recurse`. If `moira rm` refuses, leave the folder and name it in your report; do not look for another way to delete it.
- Scratch folder: `moira mktemp` (Bash: `TMP=$(moira mktemp --format posix)`). The folder is already registered and `moira rm` accepts it. A plain `mkdir` also gets a right.
- A disposable copy, clone, build or mutation bench goes under its own `moira mktemp` folder, never in a folder made at the root of the user profile, and never in a folder another task made. Clone a local repository with `git clone --no-hardlinks`: without it the pack objects are hard links older than the folder, and `moira rm` refuses (`MOIRA-E-MOVED-IN`). Link nothing from a scratch folder to a real folder (junction, symlink, shared `node_modules`).
- Run `moira rm` at the end of the task that made the folder, not at the end of the session: a right expires (`[rights] duration`, one day by default) and the folder then stays on disk.
- A folder moved under an existing right blocks `moira rm` until the operator runs `moira grant`. Do not work around it: report it. When you ask the operator for a grant, give the full command: `moira grant <dir> --repo <your working repository>` (the scope of a grant is a repository, and the operator's console may be anywhere).
- `moira grant`, `forget`, `config accept`, `db init`, `clock reset`, `trash restore` and `trash adopt` are reserved to the operator. Never run them, nor `moira hook` by hand.
```

## 7. Rollback

Disable or uninstall the plugin (`/plugin`, or `/plugin uninstall moira@moirai`), or remove the ten `moira hook` entries from `settings.json` if you wired them by hand. Nothing else changes: `moira rm` and `moira mktemp` stay commands that nobody calls, and the data folders can stay. If you removed deny rules at activation, restore them first (plan § 11, lot 4).

## 8. Known limits

See [`docs/plan.md`](docs/plan.md), section "Limites connues" (in French). Those that concern installation:

- return to the default table and a configuration folder deleted entirely;
- tool call detection that can be bypassed by construction, and confirmation by retyped code;
- forgeable hook payload and `windows.db` modifiable by an agent;
- revocation at the Pre (C2), blind copies and moves (C3): what the hooks do not see;
- Pre guard (lot 3a): residues;
- `rm` latency target not established ([`docs/measures.md`](docs/measures.md)).
