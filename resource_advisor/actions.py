"""The only code that changes anything: ending processes (SIGTERM, then SIGKILL on a second confirmation) and
`docker stop`. There is deliberately no function that deletes files, images, containers or volumes.

Flow, enforced here and not in the UI:
  preview(ids)  -> fresh re-evaluation; refuses protected/unknown items; returns exactly what would end + a plan id
  execute(plan) -> re-checks every pid identity (no PID reuse) and protection, sends SIGTERM / docker stop
  force(plan)   -> only for survivors of execute(), only after the user confirms again; SIGKILL
"""

from __future__ import annotations

import os
import secrets
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from . import audit
from .model import PROTECTED, Candidate, Snapshot

MAX_ITEMS_PER_BATCH = 10
MAX_PROCESSES_PER_BATCH = 300
PLAN_TTL_S = 180
TERM_WAIT_S = 8.0


@dataclass
class Target:
    kind: str  # "proc" | "container"
    ref: str  # "p:pid:ticks" or "c:id"
    label: str
    item: str  # candidate id it belongs to
    rss_mb: float = 0.0


@dataclass
class Plan:
    id: str
    created: float
    stage: str  # "term" | "kill"
    items: list[dict[str, Any]]
    targets: list[Target]
    refused: list[dict[str, str]]
    llm_warnings: list[dict[str, str]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        procs = [t for t in self.targets if t.kind == "proc"]
        conts = [t for t in self.targets if t.kind == "container"]
        return {
            "plan_id": self.id, "stage": self.stage, "items": self.items, "refused": self.refused,
            "llm_warnings": self.llm_warnings,
            "process_count": len(procs), "container_count": len(conts),
            "ram_mb": round(sum(t.rss_mb for t in self.targets)),
            "targets": [{"kind": t.kind, "ref": t.ref, "label": t.label, "item": t.item, "rss_mb": t.rss_mb}
                        for t in self.targets],
        }


def _parse_proc_ref(ref: str) -> tuple[int, int]:
    _, pid, ticks = ref.split(":")
    return int(pid), int(ticks)


class Actions:
    """Holds pending plans. All side effects are injected so tests can prove the gates without touching the system."""

    def __init__(
        self,
        fresh: Callable[[], tuple[Snapshot, list[Candidate]]],
        identity: Callable[[int], tuple[int, int] | None],
        send_signal: Callable[[int, int], None] = os.kill,
        docker_stop: Callable[[str], bool] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        my_uid: int | None = None,
    ) -> None:
        self._fresh = fresh
        self._identity = identity
        self._signal = send_signal
        self._docker_stop = docker_stop or _docker_stop
        self._sleep = sleep
        self._uid = os.getuid() if my_uid is None else my_uid
        self._plans: dict[str, Plan] = {}
        self._lock = threading.Lock()  # the HTTP server is threaded; plans are created and consumed concurrently
        self.llm_advice: dict[str, dict[str, str]] = {}  # candidate id -> {"verdict","note"}; advice only
        self.disabled_reason = ""  # non-empty = every preview is refused (e.g. broken config)

    # ---------- preview ----------
    def preview(self, ids: Iterable[str]) -> dict[str, Any]:
        wanted = list(dict.fromkeys(ids))
        if self.disabled_reason:
            audit.log("refuse", reason=self.disabled_reason)
            return {"error": self.disabled_reason}
        if not wanted:
            return {"error": "nothing selected"}
        if len(wanted) > MAX_ITEMS_PER_BATCH:
            audit.log("refuse", reason="batch too large", count=len(wanted))
            return {"error": f"Select at most {MAX_ITEMS_PER_BATCH} items at once (you selected {len(wanted)})."}
        snap, cands = self._fresh()
        by_id = {c.id: c for c in cands}
        procs = {f"p:{p.pid}:{p.start_ticks}": p for p in snap.procs}
        conts = {f"c:{c.id}": c for c in snap.containers}
        items, targets, refused, llm_warn = [], [], [], []
        for cid in wanted:
            c = by_id.get(cid)
            if c is None:
                refused.append({"id": cid, "reason": "no longer running or changed since the report; refresh"})
                continue
            if c.verdict == PROTECTED:
                refused.append({"id": cid, "label": c.label, "reason": c.reason})
                continue
            adv = self.llm_advice.get(cid)
            if adv and adv.get("verdict") in ("keep", "protected", "review"):
                llm_warn.append({"id": cid, "label": c.label, "note": adv.get("note", "")})
            items.append({"id": cid, "label": c.label, "kind": c.kind, "reason": c.reason, "rss_mb": c.rss_mb})
            for m in c.members:
                if m.startswith("p:") and m in procs:
                    p = procs[m]
                    targets.append(Target("proc", m, f"{p.cmd} (pid {p.pid})", cid, p.rss_mb))
                elif m.startswith("c:") and m in conts:
                    k = conts[m]
                    targets.append(Target("container", m, k.name, cid, k.mem_mb))
        if sum(1 for t in targets if t.kind == "proc") > MAX_PROCESSES_PER_BATCH:
            audit.log("refuse", reason="too many processes", count=len(targets))
            return {"error": f"This would end more than {MAX_PROCESSES_PER_BATCH} processes. Select fewer items."}
        plan = Plan(secrets.token_urlsafe(16), time.time(), "term", items, targets, refused, llm_warn)
        with self._lock:
            self._gc()
            if targets:
                self._plans[plan.id] = plan
        audit.log("preview", plan=plan.id, items=[i["label"] for i in items], refused=refused,
                  processes=sum(1 for t in targets if t.kind == "proc"),
                  containers=sum(1 for t in targets if t.kind == "container"))
        out = plan.summary()
        if not targets:
            out["plan_id"] = ""
        return out

    def _gc(self) -> None:  # caller holds self._lock
        now = time.time()
        for key in [k for k, plan in self._plans.items() if now - plan.created > PLAN_TTL_S]:
            self._plans.pop(key, None)

    def _take(self, plan_id: str, stage: str) -> Plan | None:
        with self._lock:
            self._gc()
            plan = self._plans.pop(plan_id, None)  # single use
        return plan if plan and plan.stage == stage else None

    def _still_same(self, ref: str) -> bool:
        pid, ticks = _parse_proc_ref(ref)
        ident = self._identity(pid)
        return ident is not None and ident[0] == self._uid and ident[1] == ticks

    # ---------- execute (SIGTERM / docker stop) ----------
    def execute(self, plan_id: str) -> dict[str, Any]:
        plan = self._take(plan_id, "term")
        if plan is None:
            audit.log("refuse", reason="unknown or expired plan", plan=plan_id)
            return {"error": "This preview expired or was already used. Preview again."}
        # Protection is re-evaluated now, not trusted from the preview.
        _, cands = self._fresh()
        still_allowed = {c.id for c in cands if c.verdict != PROTECTED}
        done, skipped, failed = [], [], []
        for t in plan.targets:
            if t.item not in still_allowed:
                skipped.append({"ref": t.ref, "label": t.label, "reason": "now protected or gone"})
                continue
            if t.kind == "proc":
                if not self._still_same(t.ref):
                    skipped.append({"ref": t.ref, "label": t.label, "reason": "already ended or pid reused"})
                    continue
                try:
                    self._signal(_parse_proc_ref(t.ref)[0], signal.SIGTERM)
                    done.append(t)
                except OSError as e:
                    failed.append({"ref": t.ref, "label": t.label, "reason": type(e).__name__})
            else:
                if self._docker_stop(t.ref[2:]):
                    done.append(t)
                else:
                    failed.append({"ref": t.ref, "label": t.label, "reason": "docker stop failed"})
        waited = 0.0
        procs_sent = [t for t in done if t.kind == "proc"]
        while procs_sent and waited < TERM_WAIT_S and any(self._still_same(t.ref) for t in procs_sent):
            self._sleep(0.5)
            waited += 0.5
        survivors = [t for t in procs_sent if self._still_same(t.ref)]
        result: dict[str, Any] = {
            "stopped": [t.label for t in done if t not in survivors], "skipped": skipped, "failed": failed,
            "survivors": [t.label for t in survivors], "force_plan_id": "",
        }
        if survivors:
            fp = Plan(secrets.token_urlsafe(16), time.time(), "kill", plan.items, survivors, [])
            with self._lock:
                self._plans[fp.id] = fp
            result["force_plan_id"] = fp.id
        audit.log("stop", plan=plan.id, sent=[t.label for t in done], survivors=result["survivors"],
                  skipped=skipped, failed=failed)
        return result

    # ---------- force (SIGKILL), only survivors, only after a second confirmation ----------
    def force(self, plan_id: str) -> dict[str, Any]:
        plan = self._take(plan_id, "kill")
        if plan is None:
            audit.log("refuse", reason="unknown or expired force plan", plan=plan_id)
            return {"error": "This confirmation expired. Preview again."}
        _, cands = self._fresh()
        still_allowed = {c.id for c in cands if c.verdict != PROTECTED}
        killed, skipped = [], []
        for t in plan.targets:
            if t.kind != "proc" or t.item not in still_allowed or not self._still_same(t.ref):
                skipped.append(t.label)
                continue
            try:
                self._signal(_parse_proc_ref(t.ref)[0], signal.SIGKILL)
                killed.append(t.label)
            except OSError:
                skipped.append(t.label)
        audit.log("kill", plan=plan.id, killed=killed, skipped=skipped)
        return {"killed": killed, "skipped": skipped}


def _docker_stop(container_id: str) -> bool:
    if not container_id.isalnum():
        return False
    try:
        # 60 s grace: databases inside need time to flush before docker escalates to SIGKILL
        subprocess.run(["docker", "stop", "--time", "60", container_id], capture_output=True, timeout=120, check=True)
        return True
    except (OSError, subprocess.SubprocessError):
        return False
