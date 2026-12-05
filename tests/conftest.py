"""Synthetic fixtures. Names are generic on purpose: no real machine, user or project data in this repo."""

from __future__ import annotations

import itertools

import pytest

from resource_advisor.model import Container, Proc, Snapshot

ME = 1000
_pids = itertools.count(5000)


def proc(name: str, *, pid: int | None = None, ppid: int = 1500, uid: int = ME, rss: float = 500.0, cpu: float = 0.0,
         age_h: float = 5.0, cmd: str | None = None, exe: str | None = None, gpu: float = 0.0, unit: str = "",
         desktop_app: bool = False, ticks: int | None = None) -> Proc:
    pid = pid if pid is not None else next(_pids)
    return Proc(pid=pid, ppid=ppid, uid=uid, name=name[:15], exe_name=exe if exe is not None else name,
                cmd=cmd or name, rss_mb=rss, cpu_pct=cpu, age_s=age_h * 3600,
                start_ticks=ticks if ticks is not None else pid * 10, gpu_mb=gpu, unit=unit, desktop_app=desktop_app)


def container(name: str, project: str = "", *, mem: float = 100.0, cpu: float = 0.0, age_h: float | None = 30.0,
              image: str = "postgres:16", cid: str | None = None) -> Container:
    return Container(id=cid or f"{abs(hash((name, project))) % 16**12:012x}", name=name, project=project, image=image,
                     mem_mb=mem, cpu_pct=cpu, age_s=None if age_h is None else age_h * 3600)


def snap(procs: list[Proc], containers: list[Container] | None = None, my_pid: int = 99999,
         ancestors: frozenset[int] = frozenset()) -> Snapshot:
    return Snapshot(taken_at=0.0, my_uid=ME, my_pid=my_pid, ancestors=ancestors, procs=procs,
                    containers=containers or [], disk=[], totals={"ram_total_mb": 16000, "ram_available_mb": 4000})


# Modelled on a real manual survey, with synthetic names (see docs/designs).
def golden() -> Snapshot:
    shell = proc("gnome-shell", pid=1500, ppid=1400, rss=1800, cpu=11)
    agent = proc("claude", pid=1600, ppid=1500, rss=600, cpu=10)
    agent_tool = proc("node", pid=1601, ppid=1600, rss=250, cmd="node server.js", age_h=13)
    browser_main = proc("browser", pid=1700, ppid=1500, rss=900, cpu=1, age_h=15, desktop_app=True)
    renderers = [proc("browser", ppid=1700, rss=250, cpu=0.1, age_h=3, desktop_app=True) for _ in range(8)]
    idle_server = proc("python3", pid=1800, ppid=1500, rss=680, cpu=0.3, age_h=15, cmd="python3 -m speech_server")
    busy_vm = proc("qemu-system-x86", pid=1900, ppid=1, rss=10000, cpu=600, age_h=1, unit="build-vm.service")
    workflow_service = proc("node", pid=2000, ppid=1, rss=580, cpu=0.0, age_h=16, cmd="node automation",
                            unit="automation.service")
    model_server = proc("model-runner", pid=2100, ppid=1, uid=990, rss=1500, age_h=16)
    editor = proc("soffice.bin", pid=2200, ppid=1500, rss=414, age_h=2)
    pwmgr = proc("keepassxc", pid=2300, ppid=1500, rss=300, age_h=10)
    game = proc("steam", pid=2400, ppid=1500, rss=1700, age_h=15)
    fresh = proc("python3", pid=2500, ppid=1500, rss=900, age_h=0.05, cmd="python3 train.py")
    root_daemon = proc("dockerd", pid=2600, ppid=1, uid=0, rss=800, age_h=16)
    small = proc("helper", pid=2700, ppid=1500, rss=60, age_h=10)
    procs = [shell, agent, agent_tool, browser_main, *renderers, idle_server, busy_vm, workflow_service, model_server,
             editor, pwmgr, game, fresh, root_daemon, small]
    conts = [
        container("old-project-db", "old-project", mem=170), container("old-project-analytics", "old-project", mem=680,
                                                                         cpu=0.5),
        container("vault-backend", "secrets-vault", mem=820, image="example/vault:1"),
        container("app-db", "fresh-stack", mem=300, age_h=0.1),
        container("tiny", "tiny-stack", mem=40),
    ]
    return snap(procs, conts)


@pytest.fixture
def golden_snapshot() -> Snapshot:
    return golden()
