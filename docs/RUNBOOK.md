# Runbook

## Where things live (per user)
| What | Path |
|---|---|
| Audit log | `~/.local/state/resource-advisor/audit.jsonl` |
| Running UI (port + one-time key, mode 0600) | `~/.local/state/resource-advisor/ui.json` |
| Config | `~/.config/resource-advisor/config.json` |
| Login check | `~/.config/autostart/resource-advisor.desktop` |
| Menu entry / desktop icon | `~/.local/share/applications/resource-advisor.desktop`, `<Desktop>/resource-advisor.desktop` |

## Common problems
| Symptom | Cause / fix |
|---|---|
| "Docker not measured" | user not in the `docker` group; add it or ignore (processes still work) |
| Second opinion button disabled | `claude` CLI not on PATH; install Claude Code and run `claude` once to log in |
| Second opinion "failed" | check `audit.jsonl` (`action: llm`); not logged in or offline; rules still apply |
| "Stopping is disabled" banner | the config file is invalid, has a wrong type or an unknown key (typo); fix it, reopen |
| Desktop icon not runnable | GNOME: right-click -> Allow Launching (the installer sets `metadata::trusted`) |
| No login notification | nothing was idle and big; see `login_check` entries in `audit.jsonl` |
| Something was stopped by mistake | `audit.jsonl` lists it; restart the app, or `docker start <name>` for a stack |

## Turn it off
| Goal | Do |
|---|---|
| Stop the open UI now | close the tab: the server exits after 20 min without its page and blanks the key in `ui.json` |
| No more login check | `resource-advisor --uninstall` (removes autostart, menu entry, desktop icon, icon file only) |
| Remove completely | `resource-advisor --uninstall`, then `pipx uninstall resource-advisor`; the audit log and config stay until you delete `~/.local/state/resource-advisor` and `~/.config/resource-advisor` yourself |

## Release
Bump `version` in `pyproject.toml` and `resource_advisor/__init__.py`, add a `CHANGELOG.md` section, tag `vX.Y.Z`,
push the tag (the release workflow publishes notes).
