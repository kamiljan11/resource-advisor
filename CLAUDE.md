# Working rules for this repo (humans and AI agents)

## Project context
Resource Advisor: a Linux desktop helper that reports what uses RAM / CPU / GPU / disk, explains each line, and lets
the user stop selected processes or container stacks after a preview. Read `README.md` (what), `docs/ARCHITECTURE.md`
(how), `docs/adr/` (why). Stack: Python 3.10+ standard library only; UI is one HTML file served on 127.0.0.1.

## Non-negotiable safety rules
1. Nothing is ever done automatically. Every stop goes through `actions.preview()` -> user confirmation -> `execute()`.
2. Protection is decided in code (`protect.py`, `rules.py`). Model output may only make items more cautious.
3. No code path deletes data (files, caches, images, containers, volumes). Docker calls are limited to
   `ps`, `stats`, `inspect`, `system df`, `stop`. `tests/test_no_delete_path.py` enforces this; do not weaken it.
4. Command-line arguments never leave the machine or enter logs (`collect.safe_cmd`, `protect.scrub`).
5. The model runs via the user's Claude Code login; never add an API-key code path.
6. Tests and fixtures use synthetic names only: no real hostnames, users, paths or project names.

## Workflow
- Small atomic changes; new logic ships with tests; `ruff check . && pytest -q` must be green.
- Do not disable linters or tests to make CI pass; fix the cause.
- Architectural change (new module, dependency, data source, action type) -> ADR in `docs/adr/` first.
- Code, comments, commits and docs in English. Conventional Commits for commit and PR titles.
- Feature branch -> PR -> green CI -> merge.

## PG markers (read by the maintainer's tooling)
- `pg.tier_floor: T2`
- `pg.phase: mvp`
- `pg.code_lang: en`
- `pg.ownership: oss`
