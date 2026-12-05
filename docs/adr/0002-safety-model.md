# ADR-0002: Safety model: rules decide, the model only advises, nothing is deleted

Date: 2026-12-05. Status: accepted.

## Decision
- What may be offered is decided by deterministic rules in code (`protect.py`, `rules.py`). The language model's
  answer is parsed as data; it can only make an item more cautious (`llm.validate_advice`).
- The only actions are SIGTERM, SIGKILL (survivors, second confirmation) and `docker stop`. There is no function
  that deletes files, caches, images, containers or volumes; `tests/test_no_delete_path.py` enforces it structurally.
- Every action goes through a single-use preview plan and a re-check at click time (pid + start time, protection).
- The model runs through the user's Claude Code login; `ANTHROPIC_API_KEY` is removed from its environment so a
  paid key is never used by accident; the model gets no tools.

## Rejected
- "Auto-stop idle things at login": an idle sample cannot know that a paused project is still needed.
- Disk cleaning in v1: deleting is irreversible; report and hints only.

## Consequences
Users may see fewer suggestions than they expect (desktop apps are "your call", services are protected). This is
intended: a missed saving is cheap, a wrong stop is not.
