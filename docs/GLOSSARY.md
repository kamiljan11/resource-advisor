# Glossary

| Term in code | Meaning |
|---|---|
| `Snapshot` | one read-only measurement of processes, containers, disk and totals |
| `Candidate` | one line in the report: an app (process group) or a container stack |
| app | processes of the same program where children join their parent's group (browser renderers) |
| stack | containers of one compose project (or a single container without one) |
| verdict | `suggest_stop`, `review` ("your call"), `keep`, `protected`; ordered by caution |
| protected | never offered for stopping; reason shown |
| plan | single-use, 3-minute token for exactly the previewed targets |
| second opinion | optional advice from Claude; may only increase caution |
| desktop app | process in an `app-*` / `snap.*` / `flatpak-*` scope: launched by the user |
| service | process owned by a systemd `*.service` unit (not an app scope): protected |
