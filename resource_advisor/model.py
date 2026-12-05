"""Plain data types shared by the collector, the rules and the UI. No I/O here."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    uid: int
    name: str  # kernel comm (max 15 chars)
    exe_name: str  # basename of the executable, "" when unreadable
    cmd: str  # program name + at most a script name; never arguments (they may hold secrets)
    rss_mb: float
    cpu_pct: float  # percent of one core over the sampling window
    age_s: float
    start_ticks: int  # /proc/<pid>/stat field 22: identity check against PID reuse
    gpu_mb: float = 0.0
    tty: bool = False
    unit: str = ""  # systemd unit that owns it when that unit is a background service, else ""
    desktop_app: bool = False  # launched by the user from the desktop (app-*/snap.*/flatpak scope)
    engine: str = ""  # known database/writer word found in the arguments of a JVM process; only this word is kept


@dataclass(frozen=True)
class Container:
    id: str
    name: str
    project: str  # compose project, "" when none
    image: str
    mem_mb: float
    cpu_pct: float
    age_s: float | None
    state: str = "running"
    auto_remove: bool = False  # started with `docker run --rm`: a stop would also delete it


@dataclass(frozen=True)
class DiskEntry:
    label: str
    path: str  # already shortened: home replaced by "~"
    size_gb: float
    note: str


@dataclass
class Snapshot:
    taken_at: float
    my_uid: int
    my_pid: int
    ancestors: frozenset[int]  # pids above this program (never offered)
    procs: list[Proc]
    containers: list[Container]
    disk: list[DiskEntry]
    totals: dict[str, Any]
    warnings: list[str] = field(default_factory=list)


# Verdicts, from least to most cautious. The model may only move an item to the right (more cautious).
SUGGEST_STOP = "suggest_stop"
REVIEW = "review"
KEEP = "keep"
PROTECTED = "protected"
CAUTION_ORDER = (SUGGEST_STOP, REVIEW, KEEP, PROTECTED)


@dataclass
class Candidate:
    id: str  # "p:<pid>:<start_ticks>" for a process group root, "c:<container id>" for a container stack member
    kind: str  # "app" | "stack"
    label: str
    verdict: str
    reason: str
    rss_mb: float
    cpu_pct: float
    gpu_mb: float
    age_s: float | None
    members: list[str]  # ids that a stop would end (process ids "p:pid:ticks" or container ids "c:id")
    protected_reason: str = ""
    llm_note: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)
