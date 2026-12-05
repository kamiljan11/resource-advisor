# Resource Advisor

See what is eating RAM, CPU, GPU and disk on your Linux desktop, read **why** each thing is (or is not) worth
stopping, and stop it **safely**: nothing happens without your click, and you always see a preview first.

- **Report first, never automatic.** At login it checks quietly and, if something big has been idle for hours, shows
  one notification. It never stops anything by itself.
- **A reason for every line.** "Idle stack: 0.1% CPU, 684 MB RAM in 7 containers, up 17 h. Stopping keeps its data."
- **Safety gates in code.** Desktop session, system services, password managers and secret stores, AI agent sessions,
  editors and terminals (unsaved work), games, root and other users' processes, and anything started in the last
  10 minutes are **never offered**. See [Safety](#safety).
- **Batch with care.** Tick items one by one or press *Select all suggested*, then *Stop selected*: a preview lists
  every process and container that would end, with total RAM, and the button stays disabled until you tick
  "I checked the list". Max 10 items per batch.
- **Optional second opinion from Claude**, through your own Claude Code login (subscription). No API key is used.
  The model can only make items *more* cautious; it can never make something stoppable.
- **Never deletes anything.** Disk usage is a report with hints, not a cleaner.
- **Zero dependencies.** Python 3.10+ standard library; the UI is a local web page on `127.0.0.1`.

![Preview before stopping](docs/img/preview.png)

## Install (2 minutes)

Requirements: Linux with systemd (tested on Ubuntu/GNOME), Python 3.10+, `pipx` (or a virtualenv). Optional:
Docker (to see containers), Claude Code CLI (for the second opinion), `notify-send` (login notification).

```bash
pipx install git+https://github.com/kamiljan11/resource-advisor
resource-advisor --report          # dry run in the terminal, changes nothing
resource-advisor --install         # login check + app menu entry + desktop icon
resource-advisor                   # open the UI in your browser
```

Uninstall: `resource-advisor --uninstall && pipx uninstall resource-advisor`.

### Install with an AI assistant (Claude Code, ChatGPT, ...)

Paste this prompt into Claude Code (or another assistant that can run commands on your machine):

```text
Install and verify "resource-advisor" from https://github.com/kamiljan11/resource-advisor on this Linux machine.
Rules: do not stop, kill or delete anything; do not use sudo; do not set or ask for any API key.
1. Check: python3 --version (need >= 3.10), which pipx (if missing, tell me how to install it with my package
   manager and stop), which docker, which claude, which notify-send. Report what is present.
2. Read the repository README and resource_advisor/actions.py and protect.py, and tell me in 5 lines what the
   program can change on my machine (expected: only SIGTERM/SIGKILL to processes I select and `docker stop`).
3. Run: pipx install git+https://github.com/kamiljan11/resource-advisor
4. Run: resource-advisor --report   and show me the first 30 lines. It must say "dry run, nothing is changed".
5. Ask me before running: resource-advisor --install   (adds a login check, an app-menu entry and a desktop icon).
6. Tell me how to open it (desktop icon or `resource-advisor`) and how to uninstall it.
```

ChatGPT without a terminal: paste the same prompt and run the commands it gives you yourself, one by one.

## Using it

| You see | Meaning |
|---|---|
| **suggest stop** | Big and idle for hours (background servers, container stacks). Reason says why. |
| **your call** | Large but active, or an app you opened yourself (browser, chat). Close it in the app if you are done. |
| **keep** | Small: stopping saves little. |
| **protected** (collapsed list) | Never offered, with the reason. |

*Ask Claude for a second opinion* sends **only** labels, sizes, ages and the rule verdicts (home paths replaced by `~`,
no command-line arguments) to `claude -p --model claude-fable-5-2` with all tools disabled. Its advice appears under
each item and can only move an item towards *keep*. Labels include program names and container/stack names: if a
name itself is confidential, leave the second opinion off (`"llm_enabled": false`). The call uses your Claude Code
login (subscription usage, no API key, no extra bill).

Stopping: processes get **SIGTERM** (a polite request to quit). If something is still running after 8 seconds, the
app offers **force-kill (SIGKILL)** for those survivors only, after a second confirmation. Containers get
`docker stop` (data kept; `docker start <name>` brings them back).

Every preview, stop, kill, refusal and model call is written to `~/.local/state/resource-advisor/audit.jsonl`.

## Configuration

`~/.config/resource-advisor/config.json` (optional; `resource-advisor --print-config-example`):

```json
{
  "protect_names": ["my-sync-client"],
  "protect_containers": ["*prod*", "my-database"],
  "model": "claude-fable-5-2",
  "llm_enabled": true,
  "min_age_minutes": 10,
  "login_delay_s": 90
}
```

Settings can only **add** protection: `min_age_minutes` below 10 is ignored, and the built-in protected lists cannot
be removed.

## Safety

| Gate | Where | Test |
|---|---|---|
| Protected processes (session, system, secrets, agents, editors, games, services, root, other users, young) | `protect.py` | `tests/test_protect_and_rules.py` |
| An app is protected if anything it would take down is protected | `rules.py` | `test_protected_child_protects_the_parent_app` |
| Preview before stop; single-use plan, expires in 3 min | `actions.py` | `tests/test_actions.py` |
| Re-check at click time: same pid **and** same start time (no PID reuse), still not protected | `actions.py` | `test_pid_reuse_is_detected`, `test_protection_rechecked_at_execute` |
| SIGKILL only for survivors, only with a second confirmation | `actions.py` | `test_sigkill_only_for_survivors_after_second_confirmation` |
| Docker: `ps`, `stats`, `inspect`, `system df`, `stop` only | `collect.py`, `actions.py` | `tests/test_no_delete_path.py` |
| No code path deletes files, images, containers or volumes | whole package | `tests/test_no_delete_path.py` (AST scan) |
| Model cannot widen what is stoppable | `llm.py` | `tests/test_llm.py` |
| Local API: loopback only, Host check (DNS rebinding), per-run token, Origin check, JSON only | `server.py` | `tests/test_collect_server_config.py` |

## Develop

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e . ruff pytest
ruff check . && pytest -q
python -m resource_advisor --report
```

Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Decisions: [docs/adr/](docs/adr/).

## Limits (v0.1)

- Process measurement is Linux only (`/proc`). The UI and rules are portable; a macOS/Windows collector is welcome.
- "Idle" means idle during a 2-second sample, plus age and size. It cannot know that you still need a paused project;
  that is why nothing is automatic and stacks only get `docker stop`.
- GPU per process: AMD/Intel via DRM `fdinfo`, NVIDIA via `nvidia-smi` when installed.

## License

MIT, see [LICENSE](LICENSE).
