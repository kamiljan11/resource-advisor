# Runbook

## Where things live (per user)
| What | Path |
|---|---|
| Audit log | `~/.local/state/resource-advisor/audit.jsonl` |
| Port of the running UI | `~/.local/state/resource-advisor/ui.port` |
| Config | `~/.config/resource-advisor/config.json` |
| Login check | `~/.config/autostart/resource-advisor.desktop` |
| Menu entry / desktop icon | `~/.local/share/applications/resource-advisor.desktop`, `<Desktop>/resource-advisor.desktop` |

## Common problems
| Symptom | Cause / fix |
|---|---|
| "Docker not measured" | user not in the `docker` group; add it or ignore (processes still work) |
| Second opinion button disabled | `claude` CLI not on PATH; install Claude Code and run `claude` once to log in |
| Second opinion "failed" | check `audit.jsonl` (`action: llm`); not logged in or offline; rules still apply |
| Desktop icon not runnable | GNOME: right-click -> Allow Launching (the installer sets `metadata::trusted`) |
| No login notification | nothing was idle and big; see `login_check` entries in `audit.jsonl` |
| Something was stopped by mistake | `audit.jsonl` lists it; restart the app, or `docker start <name>` for a stack |

## Release
Bump `version` in `pyproject.toml` and `resource_advisor/__init__.py`, add a `CHANGELOG.md` section, tag `vX.Y.Z`,
push the tag (the release workflow publishes notes).
