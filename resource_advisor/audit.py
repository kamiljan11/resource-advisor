"""Append-only audit log: one JSON line per preview, stop, kill, refusal and model call."""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "resource-advisor"


def private_state_dir() -> Path:
    """The state dir, created if needed and always set to 0700 (also fixes installs made with looser modes)."""
    d = state_dir()
    d.mkdir(mode=stat.S_IRWXU, parents=True, exist_ok=True)
    d.chmod(stat.S_IRWXU)  # owner only (0700), also when an older install left it wider
    return d


def log(action: str, **fields: Any) -> None:
    """Never raises: a full disk must not break the UI, but the failure is printed to stderr."""
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "action": action, **fields}
    try:
        d = private_state_dir()  # what was stopped is nobody else's business
        fd = os.open(d / "audit.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    except OSError as e:
        print(f"resource-advisor: audit log write failed ({e}); record: {rec}", file=sys.stderr, flush=True)


def tail(n: int = 50) -> list[dict[str, Any]]:
    path = state_dir() / "audit.jsonl"
    try:
        with open(path, "rb") as f:  # read only the end: the log is append-only and may grow for months
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 256 * 1024))
            lines = f.read().decode("utf-8", errors="replace").splitlines()[-n:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
