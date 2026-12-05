from __future__ import annotations

import signal

import pytest

from resource_advisor import actions, rules
from resource_advisor.actions import Actions
from resource_advisor.model import PROTECTED, SUGGEST_STOP

from .conftest import ME, golden


class World:
    """Fake system: which pids are alive (pid -> start ticks), signals sent, docker stops."""

    def __init__(self):
        self.snap = golden()
        self.alive = {p.pid: p.start_ticks for p in self.snap.procs}
        self.signals: list[tuple[int, int]] = []
        self.stopped: list[str] = []
        self.ignore_term: set[int] = set()

    def fresh(self):
        return self.snap, rules.evaluate(self.snap)

    def identity(self, pid):
        return (ME, self.alive[pid]) if pid in self.alive else None

    def send(self, pid, sig):
        self.signals.append((pid, sig))
        if sig == signal.SIGKILL or pid not in self.ignore_term:
            self.alive.pop(pid, None)

    def docker_stop(self, cid):
        self.stopped.append(cid)
        return True

    def actions(self):
        return Actions(self.fresh, self.identity, self.send, self.docker_stop, sleep=lambda s: None, my_uid=ME)


@pytest.fixture(autouse=True)
def _audit_to_tmp(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))


def cid(w, label):
    return next(c.id for c in rules.evaluate(w.snap) if c.label == label)


def test_preview_refuses_protected_and_unknown_and_sends_nothing():
    w = World()
    a = w.actions()
    prot = [c.id for c in rules.evaluate(w.snap) if c.verdict == PROTECTED][: actions.MAX_ITEMS_PER_BATCH - 1]
    p = a.preview([*prot, "app:1:1"])
    assert p["plan_id"] == "" and len(p["refused"]) == len(prot) + 1
    assert w.signals == [] and w.stopped == []


def test_full_flow_term_only_then_audit(tmp_path):
    w = World()
    a = w.actions()
    target = cid(w, "python -m speech_server")
    p = a.preview([target])
    assert p["process_count"] == 1 and p["plan_id"]
    assert w.signals == []  # preview never acts
    r = a.execute(p["plan_id"])
    assert w.signals == [(1800, signal.SIGTERM)]
    assert r["survivors"] == [] and r["force_plan_id"] == ""
    log = (tmp_path / "resource-advisor" / "audit.jsonl").read_text()
    assert '"action": "preview"' in log and '"action": "stop"' in log


def test_plan_is_single_use_and_expires(monkeypatch):
    w = World()
    a = w.actions()
    p = a.preview([cid(w, "python -m speech_server")])
    a.execute(p["plan_id"])
    assert "error" in a.execute(p["plan_id"])
    p2 = a.preview([cid(w, "old-project")])
    monkeypatch.setattr(actions.time, "time", lambda: 10**12)
    assert "error" in a.execute(p2["plan_id"])
    assert w.stopped == []


def test_pid_reuse_is_detected():
    w = World()
    a = w.actions()
    p = a.preview([cid(w, "python -m speech_server")])
    w.alive[1800] = 123456  # same pid, different process
    r = a.execute(p["plan_id"])
    assert w.signals == [] and r["skipped"][0]["reason"].startswith("already ended")


def test_protection_rechecked_at_execute():
    w = World()
    a = w.actions()
    p = a.preview([cid(w, "python -m speech_server")])
    # between preview and click the process became part of the desktop session (e.g. user-protected): now protected
    w.snap.procs[:] = [q if q.pid != 1800 else q.__class__(**{**q.__dict__, "uid": 0}) for q in w.snap.procs]
    r = a.execute(p["plan_id"])
    assert w.signals == [] and r["skipped"]


def test_sigkill_only_for_survivors_after_second_confirmation():
    w = World()
    w.ignore_term.add(1800)
    a = w.actions()
    p = a.preview([cid(w, "python -m speech_server")])
    r = a.execute(p["plan_id"])
    assert r["survivors"] and r["force_plan_id"]
    assert all(sig == signal.SIGTERM for _, sig in w.signals)
    assert "error" in a.force(p["plan_id"])  # the term plan cannot be used to kill
    k = a.force(r["force_plan_id"])
    assert k["killed"] and w.signals[-1] == (1800, signal.SIGKILL)
    assert "error" in a.force(r["force_plan_id"])  # single use


def test_containers_only_docker_stop():
    w = World()
    a = w.actions()
    p = a.preview([cid(w, "old-project")])
    assert p["container_count"] == 2 and p["process_count"] == 0
    a.execute(p["plan_id"])
    assert len(w.stopped) == 2 and w.signals == []


def test_batch_limits():
    w = World()
    a = w.actions()
    too_many = [f"app:{i}:1" for i in range(actions.MAX_ITEMS_PER_BATCH + 1)]
    assert "at most" in a.preview(too_many)["error"]
    assert "error" in a.preview([])


def test_accept_all_suggested_preview_lists_everything():
    w = World()
    a = w.actions()
    sug = [c.id for c in rules.evaluate(w.snap) if c.verdict == SUGGEST_STOP]
    p = a.preview(sug)
    assert {i["id"] for i in p["items"]} == set(sug)
    assert p["process_count"] + p["container_count"] == len(p["targets"]) == 3
    assert all(i["reason"] for i in p["items"])


def test_docker_stop_rejects_odd_ids(monkeypatch):
    called = []
    monkeypatch.setattr(actions.subprocess, "run", lambda *a, **k: called.append(a))
    assert actions._docker_stop("abc; rm -rf /") is False and called == []
    assert actions._docker_stop("abc123") is True
    assert called[0][0] == ["docker", "stop", "--time", "20", "abc123"]
