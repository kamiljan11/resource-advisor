"""Deterministic rules (0 tokens): group processes into apps and containers into stacks, then give each a verdict
and a plain-language reason. Pure functions over a Snapshot."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from .model import KEEP, PROTECTED, REVIEW, SUGGEST_STOP, Candidate, Container, Proc, Snapshot
from .protect import container_protection, is_database_image, is_writer, process_protection, session_descendants


@dataclass(frozen=True)
class Thresholds:
    min_age_s: float = 10 * 60  # anything younger is protected
    idle_cpu_pct: float = 2.0  # below this (summed over the app) counts as idle during the sample
    idle_app_min_mb: float = 300.0  # idle app at least this big -> suggest stop
    idle_app_min_age_s: float = 2 * 3600
    idle_stack_min_age_s: float = 6 * 3600
    idle_stack_min_mb: float = 150.0
    show_min_mb: float = 50.0  # smaller and idle apps are not listed at all
    busy_cpu_pct: float = 50.0


def proc_id(p: Proc) -> str:
    return f"p:{p.pid}:{p.start_ticks}"


def app_key(p: Proc) -> str:
    """Group key: the program, or for interpreters the program plus module/script (two Python servers differ)."""
    parts = p.cmd.split()
    prog = parts[0] if parts else p.name
    if prog.startswith(("python", "node", "ruby", "perl", "php")):
        prog = re.sub(r"[\d.]+$", "", prog)  # python3.12 and python3 are the same app
    if len(parts) > 1:
        return " ".join([prog, *parts[1:]])
    return prog or p.name


def _fmt_age(s: float | None) -> str:
    if s is None:
        return "unknown time"
    if s >= 86400:
        return f"{s / 86400:.0f} d"
    if s >= 3600:
        return f"{s / 3600:.0f} h"
    return f"{s / 60:.0f} min"


def group_apps(procs: Iterable[Proc]) -> dict[str, list[Proc]]:
    """Children that run the same app as their parent join the parent's group (browser renderers, workers)."""
    plist = list(procs)
    by_pid = {p.pid: p for p in plist}
    groups: dict[str, list[Proc]] = {}
    for p in plist:
        key = app_key(p)
        root = p
        seen: set[int] = set()
        while root.ppid in by_pid and root.ppid not in seen and app_key(by_pid[root.ppid]) == key:
            seen.add(root.pid)
            root = by_pid[root.ppid]
        groups.setdefault(f"{key}#{root.pid}", []).append(p)
    return groups


def descendants(pids: Iterable[int], procs: Iterable[Proc]) -> set[int]:
    children: dict[int, list[int]] = {}
    for p in procs:
        children.setdefault(p.ppid, []).append(p.pid)
    out: set[int] = set()
    stack = list(pids)
    while stack:
        for c in children.get(stack.pop(), ()):
            if c not in out:
                out.add(c)
                stack.append(c)
    return out


def app_candidates(snap: Snapshot, th: Thresholds, extra_names: Iterable[str] = ()) -> list[Candidate]:
    extra = tuple(extra_names)
    sess = session_descendants(snap.procs)
    by_pid = {p.pid: p for p in snap.procs}

    def protection(p: Proc) -> str:
        # age is judged for the whole app below (a fresh browser tab must not hide a 10 h old browser)
        return process_protection(p, my_uid=snap.my_uid, my_pid=snap.my_pid, ancestors=snap.ancestors,
                                  session_descendants=sess, extra_names=extra, min_age_s=0)

    out: list[Candidate] = []
    for gkey, members in group_apps(snap.procs).items():
        rss = round(sum(m.rss_mb for m in members), 1)
        cpu = round(sum(m.cpu_pct for m in members), 1)
        gpu = round(sum(m.gpu_mb for m in members), 1)
        age = max(m.age_s for m in members)
        if rss < th.show_min_mb and cpu < th.idle_cpu_pct and gpu < 1:
            continue
        member_pids = {m.pid for m in members}
        # what else would end: children outside the group (a stop ends the parent, its children usually follow)
        extra_pids = descendants(member_pids, snap.procs) - member_pids
        prot = next((r for m in members if (r := protection(m))), "")
        if not prot:
            prot = next((f"would also end: {r}" for pid in sorted(extra_pids) if (r := protection(by_pid[pid]))), "")
        if not prot and age < th.min_age_s:
            prot = f"started less than {int(th.min_age_s // 60)} min ago"
        label = gkey.split("#")[0]
        n = len(members) + len(extra_pids)
        size = f"{rss:.0f} MB RAM in {n} process{'es' if n != 1 else ''}"
        if prot:
            verdict, reason = PROTECTED, f"Never offered: {prot}."
        elif cpu >= th.busy_cpu_pct:
            verdict = REVIEW
            reason = f"Busy right now ({cpu:.0f}% CPU), {size}, running {_fmt_age(age)}. Probably in use."
        elif all(m.desktop_app for m in members) and rss >= th.idle_app_min_mb:
            verdict = REVIEW
            reason = (f"An app you opened: {size}, {cpu:.1f}% CPU, running {_fmt_age(age)}. "
                      "Quiet for a moment does not mean unused (open tabs, chats). Close it yourself if you are done.")
        elif any(is_writer(p) for p in members + [by_pid[pid] for pid in extra_pids]):
            verdict = REVIEW
            reason = (f"May be writing a backup, copy or install ({size}, {cpu:.1f}% CPU). Low CPU can mean it is "
                      "waiting on disk or network; stopping it mid-write can leave a broken file.")
        elif cpu < th.idle_cpu_pct and rss >= th.idle_app_min_mb and age >= th.idle_app_min_age_s:
            verdict = SUGGEST_STOP
            reason = (f"Idle: {cpu:.1f}% CPU during the sample, holds {size}, running {_fmt_age(age)}. "
                      "If you are not using it, stopping it frees that memory.")
        elif rss >= th.idle_app_min_mb or gpu >= 200:
            verdict, reason = REVIEW, f"Large ({size}{f', {gpu:.0f} MB GPU' if gpu else ''}) but active or recent."
        else:
            verdict, reason = KEEP, f"Small ({size}). Stopping it would save little."
        out.append(Candidate(
            id=f"app:{min(member_pids)}:{by_pid[min(member_pids)].start_ticks}", kind="app", label=label,
            verdict=verdict, reason=reason, rss_mb=rss, cpu_pct=cpu, gpu_mb=gpu, age_s=age,
            members=[proc_id(m) for m in sorted(members, key=lambda m: m.pid)],
            protected_reason=prot,
        ))
    return out


def stack_candidates(
    containers: Iterable[Container], th: Thresholds, extra_patterns: Iterable[str] = ()
) -> list[Candidate]:
    stacks: dict[str, list[Container]] = {}
    for c in containers:
        stacks.setdefault(c.project or c.name, []).append(c)
    out: list[Candidate] = []
    for name, members in stacks.items():
        mem = round(sum(c.mem_mb for c in members), 1)
        cpu = round(sum(c.cpu_pct for c in members), 1)
        ages = [c.age_s for c in members if c.age_s is not None]
        # the YOUNGEST member decides: a container restarted a minute ago (migration, restore) protects its stack
        age = min(ages) if ages and len(ages) == len(members) else None
        prot = next((r for c in members if (r := container_protection(c, extra_patterns))), "")
        size = f"{mem:.0f} MB RAM in {len(members)} container{'s' if len(members) != 1 else ''}"
        if prot:
            verdict, reason = PROTECTED, f"Never offered: {prot}."
        elif age is None:
            verdict, reason = REVIEW, f"{size}; start time unknown."
        elif age < th.min_age_s:
            verdict, reason = PROTECTED, f"Never offered: started less than {int(th.min_age_s // 60)} min ago."
        elif mem < th.idle_stack_min_mb and cpu < th.busy_cpu_pct:
            verdict, reason = KEEP, f"Small ({size}). Stopping it would save little."
        elif cpu < max(th.idle_cpu_pct, 1.0 * len(members)) and age >= th.idle_stack_min_age_s:
            verdict = SUGGEST_STOP
            reason = (f"Idle stack: {cpu:.1f}% CPU, {size}, up {_fmt_age(age)}. "
                      "Stopping keeps its data; 'docker start' brings it back.")
            if any(is_database_image(c.image) for c in members):
                reason += " It includes a database: docker stop gives it 60 s to shut down cleanly."
        else:
            verdict, reason = REVIEW, f"{size}, {cpu:.1f}% CPU, up {_fmt_age(age)}. Active or recent."
        out.append(Candidate(
            id=f"stack:{name}", kind="stack", label=name, verdict=verdict, reason=reason, rss_mb=mem, cpu_pct=cpu,
            gpu_mb=0.0, age_s=age, members=[f"c:{c.id}" for c in members], protected_reason=prot or (
                "young" if verdict == PROTECTED else ""),
        ))
    return out


def evaluate(snap: Snapshot, th: Thresholds | None = None, extra_names: Iterable[str] = (),
             extra_container_patterns: Iterable[str] = ()) -> list[Candidate]:
    th = th or Thresholds()
    cands = app_candidates(snap, th, extra_names) + stack_candidates(snap.containers, th, extra_container_patterns)
    order = {SUGGEST_STOP: 0, REVIEW: 1, KEEP: 2, PROTECTED: 3}
    return sorted(cands, key=lambda c: (order[c.verdict], -c.rss_mb))


def memory_context(totals: dict[str, float]) -> str:
    total, avail = totals.get("ram_total_mb", 0), totals.get("ram_available_mb", 0)
    if not total:
        return ""
    pct = avail / total * 100
    if pct >= 50:
        return f"{pct:.0f}% of RAM is free: no memory pressure, stopping things saves little right now."
    if pct >= 20:
        return f"{pct:.0f}% of RAM is free: fine, but large idle apps are worth a look."
    return f"Only {pct:.0f}% of RAM is free: stopping idle apps will help."
