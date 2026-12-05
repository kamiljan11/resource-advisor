"""Synthetic machine for `--demo`: try the UI (and take screenshots) without real data. Actions are disabled."""

from __future__ import annotations

import time

from .model import Container, DiskEntry, Proc, Snapshot

ME = 1000


def _p(pid: int, name: str, rss: float, cpu: float, age_h: float, *, ppid: int = 1500, cmd: str = "", uid: int = ME,
       gpu: float = 0.0, unit: str = "", desktop_app: bool = False) -> Proc:
    return Proc(pid=pid, ppid=ppid, uid=uid, name=name[:15], exe_name=name, cmd=cmd or name, rss_mb=rss, cpu_pct=cpu,
                age_s=age_h * 3600, start_ticks=pid * 10, gpu_mb=gpu, unit=unit, desktop_app=desktop_app)


def _c(i: int, name: str, project: str, mem: float, cpu: float, age_h: float, image: str = "postgres:16") -> Container:
    return Container(id=f"{i:012x}", name=name, project=project, image=image, mem_mb=mem, cpu_pct=cpu,
                     age_s=age_h * 3600)


def snapshot(sample_s: float = 0.0, with_disk: bool = True) -> Snapshot:
    procs = [
        _p(1500, "gnome-shell", 1800, 9, 16, ppid=1400),
        _p(1600, "claude", 600, 8, 3),
        _p(1601, "node", 250, 0, 3, ppid=1600, cmd="node mcp-server.js"),
        _p(1700, "browser", 1400, 3, 15, desktop_app=True, gpu=420),
        *[_p(1710 + i, "browser", 380, 0.2, 6, ppid=1700, desktop_app=True) for i in range(12)],
        _p(1800, "python3", 680, 0.2, 15, cmd="python3 -m speech_server"),
        _p(1850, "node", 520, 0.0, 30, cmd="node dev-server.js"),
        _p(1900, "qemu-system-x86", 10000, 400, 1, ppid=1, unit="build-vm.service"),
        _p(2000, "node", 580, 0.0, 16, ppid=1, cmd="node workflow-engine", unit="workflow-engine.service"),
        _p(2100, "model-runner", 1500, 0.0, 16, ppid=1, uid=990),
        _p(2200, "soffice.bin", 414, 0.0, 2),
        _p(2300, "keepassxc", 300, 0.0, 10),
        _p(2400, "steam", 1700, 0.5, 15),
        _p(2500, "python3", 900, 95, 0.05, cmd="python3 train.py"),
        _p(2600, "file-manager", 260, 0.0, 16, desktop_app=True),
    ]
    containers = [
        _c(1, "old-shop-db", "old-shop", 170, 0.1, 40), _c(2, "old-shop-analytics", "old-shop", 680, 0.4, 40,
                                                         "example/analytics:1"),
        _c(3, "old-shop-api", "old-shop", 230, 0.0, 40, "example/api:1"),
        _c(4, "e2e-db", "e2e-tests", 210, 0.1, 30), _c(5, "e2e-auth", "e2e-tests", 90, 0.0, 30, "example/auth:2"),
        _c(6, "vault-backend", "secrets-vault", 820, 0.5, 300, "example/vault:1"),
        _c(7, "tiny-cache", "tiny", 40, 0.0, 300, "redis:7"),
    ]
    disk = [
        DiskEntry("Root filesystem", "/", 210.5, "29% free of 738 GB"),
        DiskEntry("User cache", "~/.cache", 23.4, "Regenerable by the apps that wrote it. Clear per app if you need "
                  "space."),
        DiskEntry("Docker images", "docker", 56.0, "reclaimable 37GB (66%). Review with 'docker system df -v'; "
                  "remove only what you recognise."),
    ]
    return Snapshot(taken_at=time.time(), my_uid=ME, my_pid=99999, ancestors=frozenset(), procs=procs,
                    containers=containers, disk=disk if with_disk else [],
                    totals={"ram_total_mb": 32000, "ram_available_mb": 7800, "swap_used_mb": 300, "cpu_count": 16,
                            "load_1m": 3.2, "gpu_busy_pct": 4, "vram_used_mb": 2900, "vram_total_mb": 8192},
                    warnings=["Demo mode: synthetic data, stopping is disabled."])
