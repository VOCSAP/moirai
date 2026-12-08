# moirai

[![CI](https://github.com/VOCSAP/moirai/actions/workflows/ci.yml/badge.svg)](https://github.com/VOCSAP/moirai/actions/workflows/ci.yml)

Version française : [README.fr.md](README.fr.md)

`moira` is a Windows CLI that keeps a registry of the folders Claude Code agents create or modify, and allows a recursive delete (`moira rm`) only on those folders.

Platform: Windows only (x64 and ARM64). From WSL, use the Windows executable.

The binary and the moira plugin go together: the plugin ([VOCSAP/moirai-plug-in](https://github.com/VOCSAP/moirai-plug-in), the `plugin/` submodule) wires the hooks into Claude Code, the binary does the work.

- **Clotho**: the hooks observe a creation or a modification and open a right.
- **Lachesis**: the right lasts 24 h (configurable, `[rights]`) after the last observation.
- **Atropos**: `moira rm` deletes, only if the right is valid.

Principles:

- One-shot binary, started on every tool call. No daemon, no network, with one exception: the configuration page (see below).
- Fail closed: an unreadable configuration, an unresolved path, a reparse point on the path or a reparse point in the tree that is not a link, a missing or expired right all give a refusal.
- Authorization rests on the physical identity of the path (volume serial number + file index, read from a handle), never on its text.

## How it works for an agent

1. **Observe.** The moira plugin makes Claude Code run `moira hook <event>` before and after each Write, Edit, MultiEdit, NotebookEdit, Bash and PowerShell call. The hook compares what the disk shows between the two. A folder that was created or modified under a location that allows it gets a right, valid for `[rights] duration` after the last observation. Every later write under that folder renews the right. The hook never trusts the payload alone: it relies on the change it measured.
2. **Scratch folder.** `moira mktemp` creates a folder that is already registered. In Bash: `TMP=$(moira mktemp --format posix)`.
3. **Delete.** `moira rm <dir>` deletes a folder only if a valid right of the caller's scope covers it. Depending on the location, the folder goes to the trash (kept for a set time, `moira trash ls`, then purged) or is deleted directly. If the trash is unavailable, `rm` refuses; it never falls back to a permanent delete. Symbolic links and folder junctions inside the tree are removed first, whatever they point at, and never followed; any other reparse point refuses the call. It never deletes a location root, an ancestor of a protected object, or the root of a main repository.
4. **Classic deletes are refused.** The hook refuses at the Pre (exit code 2, one line on stderr) a recursive delete typed in a shell call: `rm -r`, `rmdir /s`, `Remove-Item -Recurse`, `find -delete`, `robocopy /MIR` or `/PURGE`. The message points to `moira rm`. It also refuses the operator-only subcommands typed as commands, and writes to moira's configuration and database folders.
5. **Moves block a right.** When a command announces a move (`mv`, `git mv`, `move`, `ren`, `Move-Item`, `Rename-Item`, `robocopy /MOV`) that brings a folder under a valid right, the hook marks that right as revoked before the command runs. `moira rm` then refuses it (`MOIRA-E-REVOKED`) until the operator runs `moira grant`.
6. **Session start hint.** At `SessionStart` and `SubagentStart` the hook observes nothing and prints one JSON line (`hookSpecificOutput.additionalContext`) telling the agent to point `TEMP`, `TMP` and `TMPDIR` at a `moira mktemp` folder before a command whose child processes create temporary folders.

What moira does not see:

- Creations made indirectly by builds, package managers or archive extraction, unless the command text names the target.
- Moves the command text does not announce (dynamic command word, interpreter script, encoded command). Such a folder can end up under a right without a mark.
- A recursive delete built at run time (`rm $FLAGS x`, `shutil.rmtree`).

These and the other known limits are listed in [`docs/plan.md`](docs/plan.md), section "Limites connues" (in French). The detection of an operator console is a guard against mistakes, not a security boundary against an agent running under the same account.

## Status

What works: physical-identity resolution, the registry, the trash, `rm`, `mktemp`, `grant`, `forget`, `ls`, `purge`, the hook for the write tools and for Bash and PowerShell (rights, renewals, revocation before a move, copies), the Pre guard, the configuration lock and the configuration page. Version 1.0.0, used in production by its author. Install it following [INSTALL.md](INSTALL.md).

Known limits:

- Observation is based on what the command text names and on what the disk shows around the call; see "What moira does not see".
- The `rm` latency target (60 ms for 10 files) is met by some measurement generations and exceeded by others, depending on the load of the machine: see [`docs/measures.md`](docs/measures.md).
- A hook payload can be forged from a tool call, so moira never trusts it alone.
- An expired right is never reactivated by a later write.

## Commands

```text
moira mktemp [--in <dir>] [--format win|posix|wsl]
moira rm [--] <path>...
moira trash ls [--all] [--json]
moira trash restore <id>
moira trash adopt <letter>:
moira purge
moira grant <dir> [--repo <path> | --session <uuid>]
moira forget <scope>
moira ls [--all] [--json] [--size]
moira config check | config accept | config ui [--stop]
moira db init | db migrate | clock reset
moira hook <event>
moira doctor [--json]
moira paths
moira version | moira --version
```

`moira grant` gives the folder to the scope of the repository of the working directory; `--repo <path>` names that repository instead (the one containing `<path>`, a worktree giving the same scope), so the operator can grant from any folder, and `--session <uuid>` names a session scope.

`moira db migrate` upgrades a database left at an older schema by a newer binary; it does nothing on a current one, refuses a newer one, and is allowed from a tool call. Without it, the hook migrates the database at the first Post that observes a write; the Pre of a call that announces a move is refused until then.

`moira doctor` checks the wiring on this machine and prints one line per check, `ok`, `warn` or `fail`: the binary (a `test-hooks` build is a failure), the first `moira.exe` on `PATH`, the data folders and databases (opened read-only), the configuration, the Claude Code hooks (plugin or `settings.json`, never both), the optional deny rules and the configuration page server. It writes nothing, is allowed from a tool call, and exits with code 1 when a check fails.

`moira hook` is started by the Claude Code hooks, with the event JSON on stdin. It exits with code 0 and writes nothing on stdout, except at `SessionStart` and `SubagentStart` (the one JSON line described above) and at the Pre where it can refuse with code 2 (cases above, plus a move whose revocation mark cannot be written).

`moira ls --size` adds, for each folder holding a right, the total size of its content (`B`, `KiB`, `MiB`, `GiB`, one decimal), before the path, and a `total` line when there are several folders (a folder inside another one, or listed twice, counts once). The walk is bounded: 2 s per folder, 10 s in all and 500 000 entries per folder. A reparse point (junction, symbolic link, mount point) is never entered and counts as zero, and the folder is flagged `links`. When a budget (`budget`), the entry cap (`cap`) or an unreadable subfolder (`unreadable`) stops the count, the size is a lower bound shown as `>= N`; a folder that is gone, replaced by another one, or not reached within the 10 s shows `?`. With `--json`, each right gets `size_bytes` (a number or `null`), `size_complete` and `size_flags`. Without `--size`, the output and the cost are unchanged.

Reserved to the operator: `grant`, `forget`, `config accept`, `db init`, `clock reset`, `trash restore`, `trash adopt`. They ask for a code displayed on the console, then for a Windows Hello check (PIN or biometrics), and are refused from a tool call. A Windows Hello PIN must be set up for the account. Accepting the configuration from the page works the same way: the code window, then the code typed into the page, then a Windows Hello check shown over that window; a Hello refusal records nothing, spends the code and does not count as a wrong code. `forget <scope>` retires a scope, named as `moira ls --all` shows it (`repo:<identity>` or `session:<uuid>`, in full), with its sessions, rights and revocation marks, in one transaction; its main repository root and git common dir stop being protected, and the next observation in that repository registers the scope again. `forget` never touches the file system.

## Configuration

`config.toml` lists locations, in order, and a default rule. Each location has a `mode`:

- `protected`: no right is ever granted, never deleted. `applies = "self"` or `"tree"` says whether it covers the folder alone or its subtree.
- `touched`: a right is granted on an observed creation or modification.
- `created`: a right is granted on an observed creation only.

`trash` is `none` (direct delete) or a retention time (`72h`, `3d`, at most 365 days). A path under no location follows `[default]`. The built-in table protects the user profile, `~/.claude` and `%TEMP%/claude`, and treats `%TEMP%` as `touched`. The detail is in [INSTALL.md](INSTALL.md), section 3.

```toml
schema = 1

[[location]]
path = "%TEMP%"
mode = "touched"
trash = "none"

[default]
mode = "created"
trash = "72h"

[rights]
duration = "24h"      # lifetime of each right and of each renewal, from 1h to 30d
renew_grant = false   # true: an observed write also extends the rights given by `grant`
```

`[rights]` is optional; without it these two values apply. They can only be set in this file (or by `moira config ui`), never by an environment variable. An unknown key or an invalid value makes the configuration invalid. Two locations on one physical folder are refused.

The content of `config.toml` is locked: a change of mode, `trash`, `applies`, locations, `[default]` or `[rights]` is refused (`MOIRA-E-CONFIG`) until the operator runs `moira config accept`. `moira config check` reports the state.

## Configuration page

`moira config ui` starts a local page; `moira config ui --stop` stops it. It is the only listening port of moira and the only long-lived process: loopback only (`127.0.0.1`), started on demand, stopped when idle for 30 minutes, never consulted by `rm`, `mktemp` or the hooks. The address carries a token.

- You edit and save `config.toml`. Saving writes the file; it is in force only once accepted.
- Two locations on one physical folder open the file editable, with an inconsistency banner and the two rows marked; saving stays disabled until it is fixed.
- Acceptance can be done from the page: the code shows in a separate moira window on the desktop, never in the browser, and you type it into the page within 120 seconds. After a save, the page opens the acceptance. The page refuses it when its server was started from a tool call.
- Two panels: Configuration, and a read-only Journal with two sub-tabs: the rights (`mktemp`, `grant`, hook) and the deletion refusals of `moira rm` (one line per refused target, with its code and a plain-language reason). Both are kept 30 days.
- The page follows the browser language, French or English.

## Documents

- [`INSTALL.md`](INSTALL.md): install (prebuilt binary or build), wire the hooks, configuration, operator commands.
- [`docs/plan.md`](docs/plan.md): the authoritative plan (in French; operator decisions O1 to O14, right model, observation, `rm`, trash, known limits).
- [`docs/measures.md`](docs/measures.md): launch measurements.
- [`docs/probes.md`](docs/probes.md): the measurements that preceded the design (in French; junctions, trash, WSL, hook payloads).
- [`probes/`](probes): the probe code.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
