# Design: resource-advisor v1 (2026-12-05)

## Goal and acceptance criterion
A desktop helper that, at login and on demand, shows which processes and containers use RAM / CPU / GPU and which of
them look idle, so the user can decide what to stop. Done = a stranger installs it in < 5 min, sees a report, and the
tests prove that protected processes are never offered and that nothing can be deleted.

## Non-goals (v1)
- No automatic action of any kind. No deletion of files, caches, images or volumes. Disk = report + suggestion text.
- No Windows/macOS process control (collector is Linux `/proc`; the rest is portable).

## Options considered
| option | verdict |
|---|---|
| GTK / tray app | rejected: needs PyGObject + a tray extension on GNOME; harder to install for a stranger |
| Electron / Tauri | rejected: heavy, adds a toolchain |
| **Python stdlib + local web page on 127.0.0.1** | chosen: zero dependencies, works in any browser, testable |

## Blast radius
The only harmful action is ending a process or stopping a container. It is gated by:
1. protection rules evaluated in code (never by the model),
2. a re-check at action time (pid start time must match the snapshot: no PID reuse),
3. an explicit click per item with a preview of what ends, SIGTERM first, SIGKILL only after a second confirmation,
4. `docker stop` only (no `rm`, no `prune`, no volumes),
5. an audit log of every action.

## Rollback
Uninstall = `resource-advisor --uninstall-autostart` + `pip uninstall resource-advisor`. A wrongly stopped container
restarts with `docker start <name>`; a stopped app is restarted by the user. Audit log says what was stopped.

## Logs
`~/.local/state/resource-advisor/audit.jsonl`: one JSON line per preview, stop, kill, refusal and LLM call
(timestamp, action, target, outcome, reason). Command lines are reduced to the program name (no arguments: they may
hold tokens).

## Threat model (lite)
- Another web page calling the local API: server binds 127.0.0.1 only, checks `Host` (DNS rebinding) and `Origin`,
  requires a per-run token that only the served page knows.
- Model output trying to widen what is killable: advice is parsed as data; ids not in the candidate list or protected
  are dropped; the model can only make an item *more* cautious.
- Prompt leakage: the model sees program names, sizes and ages only; home paths are replaced by `~`, arguments dropped.
- Paid API by accident: the CLI is started with `ANTHROPIC_API_KEY` removed from its environment, so it uses the
  Claude Code login (subscription) or fails.
