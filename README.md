# moirai

Version française : [README.fr.md](README.fr.md)

`moira` is a Windows CLI that keeps a registry of what Claude Code agents create or modify, and allows a recursive delete only on those folders.

- **Clotho**: the hooks observe a creation or a modification and open a right.
- **Lachesis**: the right lasts 24 h (configurable, `[rights]`) after the last observation.
- **Atropos**: `moira rm` deletes, only if the right is valid.

Principles: a one-shot binary started on every tool call, with no daemon and no network, with one exception: the configuration page is the only listening port and the only long-lived process: loopback only, temporary, started on demand, never consulted by rm, mktemp or the hooks; fail closed (when in doubt, `moira rm` refuses); authorization rests on the physical identity of the path (volume + file index), not on its textual form.

## Status

Delivered: slice A (resolver and physical identity, registry, configuration, trash, `rm`, `mktemp`, `grant`, `ls`), slices B1 to B3 (`moira hook` for the write tools: rights of origin `hook` and renewal, based on what the disk shows between the Pre and the Post), slices C1a, C1b, C2 and C3 (observation of Bash and PowerShell, revocation before a move, copies) and lot 3a (delete guard at the Pre of the hook). An expired right is never reactivated. The activation lot is done on the author's workstation, following [INSTALL.md](INSTALL.md). Detail per slice: `CLAUDE.md`.

Launch measurements: [`docs/measures.md`](docs/measures.md). They vary with the load of the machine: depending on the generation, the latency target of `rm` on 10 files is met or exceeded.

## Commands

```text
moira mktemp [--in <dir>] [--format win|posix|wsl]
moira rm [--] <path>...
moira trash ls [--all] [--json]
moira trash restore <id>
moira trash adopt <letter>:
moira purge
moira grant <dir> [--session <uuid>]
moira ls [--all] [--json]
moira config check | config accept | config ui [--stop]
moira db init | clock reset
moira paths
moira hook <event>
```

`moira hook` is started by the Claude Code hooks, with the event JSON on stdin; it exits with code 0, except at the Pre where it refuses with code 2 (one line on stderr, nothing written): a recursive delete (`rm -r`, `rmdir /s`, `Remove-Item -Recurse`, `find -delete`, `robocopy /MIR` or `/PURGE`; the reason points to `moira rm`), an operator-reserved subcommand typed as a command, a write to the configuration or database folder, then a move whose rights revocation cannot be written.

`grant`, `config accept`, `db init`, `clock reset`, `trash restore` and `trash adopt` are reserved to the operator: they ask for a code displayed on the console and are refused from a tool call. `config accept` can also be done from the configuration page: the code then appears in a separate window on the desktop, never in the browser, and the page is refused when it was started from a tool call. The configuration page follows the browser language (French or English, English otherwise), with a language switch at the top of the page.

## Configuration

`config.toml` lists the locations and the default rule; the `[rights]` table is optional:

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

Without `[rights]`, these two values apply. They can only be set in this file (or by `moira config ui`), never by an environment variable; an invalid value makes the configuration invalid. The content of this file is not locked by `moira config accept`: see "Known limits" in the plan.

## Documents

- [`docs/plan.md`](docs/plan.md): the authoritative plan (in French; operator decisions O1 to O13, right model, observation, `rm`, trash, lots).
- [`docs/probes.md`](docs/probes.md): the lot 1 measurements (in French; junctions, trash, WSL, hook payloads).
- [`probes/`](probes): the probe code.
