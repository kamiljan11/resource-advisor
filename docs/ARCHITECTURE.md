# Architecture

Goal: help a desktop user decide what to stop to free RAM / CPU / GPU, without ever acting on their behalf.
Quality attributes, in priority order: **safety** (never end the wrong thing, never delete), **clarity** (a reason
per line), **zero install friction** (stdlib only), then speed.

## Modules (functional core / imperative shell)

| Module | Kind | Responsibility |
|---|---|---|
| `model.py` | data | `Proc`, `Container`, `DiskEntry`, `Snapshot`, `Candidate`, verdict constants |
| `collect.py` | shell (read-only I/O) | `/proc`, DRM fdinfo, `nvidia-smi`, `docker ps/stats/inspect/system df`, `du` |
| `protect.py` | core | what is never offered; `scrub()` for text leaving the machine |
| `rules.py` | core | group processes into apps and containers into stacks; verdict + reason |
| `llm.py` | shell | optional second opinion via `claude -p`; `validate_advice()` is core |
| `actions.py` | shell (the only writer) | preview -> SIGTERM / `docker stop` -> optional SIGKILL; audit |
| `audit.py` | shell | append-only JSONL log |
| `server.py` + `ui.html` | shell | loopback HTTP server and single-page UI |
| `desktop.py`, `cli.py` | shell | `.desktop` files, command line, login check |
| `demo.py` | data | synthetic machine for `--demo` and screenshots |

Dependency direction: `cli -> server -> actions/llm/rules -> protect -> model`; `collect -> model`. Nothing imports
`actions` except `server`.

## Container view (C2)

```mermaid
flowchart LR
  user([Desktop user]) -->|click| ui[Browser page ui.html]
  ui -->|token + JSON, 127.0.0.1| srv[server.py]
  srv --> rules[rules.py + protect.py]
  srv --> act[actions.py]
  srv --> llm[llm.py]
  rules --> col[collect.py]
  col --> proc[/proc, DRM fdinfo/]
  col --> dock[(docker CLI: ps, stats, inspect, df)]
  act -->|SIGTERM / SIGKILL| procs[(user processes)]
  act -->|docker stop| dock
  act --> log[(audit.jsonl)]
  llm -->|labels, sizes only| cc[claude CLI, user's login]
  login[[GNOME autostart]] --> cli[cli.py --login] --> col
```

## Stop flow (sequence)

```mermaid
sequenceDiagram
  participant U as User
  participant P as Page
  participant S as server.py
  participant A as actions.py
  U->>P: tick items / Select all suggested
  P->>S: POST /api/preview {ids}
  S->>A: preview(ids)
  A->>A: fresh snapshot + rules, refuse protected/unknown
  A-->>P: exact list of processes/containers + plan_id (3 min, single use)
  U->>P: tick "I checked the list", click Stop
  P->>S: POST /api/stop {plan_id, confirm:true}
  S->>A: execute(plan)
  A->>A: re-check protection + pid start time, SIGTERM / docker stop, wait 8 s
  A-->>P: stopped, skipped, survivors (+ force plan)
  U->>P: optional second confirmation
  P->>S: POST /api/force {plan_id, confirm:true}
  S->>A: SIGKILL survivors only
```

## Where to change things

| Change | Place |
|---|---|
| A new program that must never be offered | `protect.py` lists (or user config `protect_names`) |
| Thresholds (idle CPU, sizes, ages) | `rules.Thresholds` |
| A new data source (e.g. macOS) | new collector returning a `Snapshot`; nothing else changes |
| Model / prompt | `llm.py` (`DEFAULT_MODEL`, `PROMPT`) or config `model` |
