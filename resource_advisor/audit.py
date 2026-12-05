"""Append-only audit log: one JSON line per preview, stop, kill, refusal and model call."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "resource-advisor"


def log(action: str, **fields: Any) -> None:
    """Never raises: a full disk must not break the UI, but the failure is printed to stderr."""
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "action": action, **fields}
    try:
        d = state_dir()
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "audit.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    except OSError as e:
        print(f"resource-advisor: audit log write failed ({e}); record: {rec}", flush=True)


def tail(n: int = 50) -> list[dict[str, Any]]:
    p = state_dir() / "audit.jsonl"
    try:
        lines = p.read_text(encoding="utf-8").splitlines()[-n:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
