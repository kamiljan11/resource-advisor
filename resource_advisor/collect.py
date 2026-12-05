"""Collector (imperative shell): reads /proc, GPU fdinfo, nvidia-smi, docker and disk usage. Read-only.

Every failed measurement becomes a warning in the snapshot instead of an exception: a partial report is better than
none, and the UI shows what could not be measured.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from .model import Container, DiskEntry, Proc, Snapshot
from .protect import JVM_ENGINE_WORDS, scrub

PROC = Path("/proc")
CMD_TIMEOUT_S = 20
_PLAIN = re.compile(r"^[\w.@+-]+$")
_SCRIPT_EXT = re.compile(r"\.(?:js|mjs|cjs|ts|py|sh|rb|pl|jar)$")
_INTERPRETERS = frozenset({"python", "python3", "node", "bun", "deno", "java", "ruby", "perl", "php", "dotnet"})


def _interp(name: str) -> bool:
    base = re.sub(r"[\d.]+$", "", name)
    return name in _INTERPRETERS or base in _INTERPRETERS


def _is_file(path: str) -> bool:
    try:
        return os.path.isfile(path)
    except (OSError, ValueError):
        return False


def safe_cmd(argv: list[str]) -> str:
    """Program name plus, for interpreters, the module or script basename. Never other arguments or paths."""
    if len(argv) == 1 and " " in argv[0]:
        argv = argv[0].split()  # Chromium-style programs rewrite their cmdline into one string
    if not argv:
        return ""
    prog = os.path.basename(argv[0]) or "?"
    prog = prog if _PLAIN.match(prog) else "?"
    out = [prog]
    if _interp(prog) and len(argv) > 1:
        rest = [a for a in argv[1:] if not (a.startswith("-") and a not in ("-m", "-jar"))]
        if "-m" in argv[1:3]:
            i = argv.index("-m")
            if i + 1 < len(argv) and _PLAIN.match(argv[i + 1]):
                out += ["-m", argv[i + 1]]
        elif rest:
            script = os.path.basename(rest[0])
            # a script name, or the basename of an absolute path that exists (a token is neither)
            if _PLAIN.match(script) and (_SCRIPT_EXT.search(script) or (rest[0].startswith("/") and _is_file(rest[0]))):
                out.append(script)
    return " ".join(out)[:80]


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def parse_stat(text: str) -> tuple[str, int, int, int, int, int] | None:
    """/proc/<pid>/stat -> (comm, ppid, tty_nr, cpu ticks, start ticks, rss pages). comm may hold spaces/parens."""
    if not text:
        return None
    lp, rp = text.find("("), text.rfind(")")
    if lp < 0 or rp < 0:
        return None
    comm = text[lp + 1:rp]
    rest = text[rp + 2:].split()
    try:
        return comm, int(rest[1]), int(rest[4]), int(rest[11]) + int(rest[12]), int(rest[19]), int(rest[21])
    except (IndexError, ValueError):
        return None


def parse_service_unit(cgroup_text: str) -> str:
    """Name of the systemd *service* that owns the process, "" for apps and the desktop session.

    Apps live in `app-*.scope` / `snap.*.scope` / `app-*.service`; things started from the shell land in
    `session.slice/...`. A plain `<name>.service` under app.slice or system.slice is a background service: stopping it
    by signal is wrong (its restart policy may bring it back) and it is usually there on purpose.
    """
    for line in cgroup_text.splitlines():
        path = line.split(":", 2)[-1]
        parts = [p for p in path.split("/") if p]
        if not parts or "session.slice" in parts:
            continue
        last = parts[-1]
        if last.endswith(".service") and not last.startswith(("app-", "user@")):
            return last
    return ""


def is_desktop_app(cgroup_text: str) -> bool:
    """True when the process runs in a scope the desktop creates for apps the user opened (menu, dock, launcher)."""
    for line in cgroup_text.splitlines():
        last = line.rsplit("/", 1)[-1]
        if last.startswith(("app-", "snap.", "flatpak-")) and last.endswith((".scope", ".service")):
            return True
    return False


def parse_uid(status_text: str) -> int:
    m = re.search(r"^Uid:\s+(\d+)", status_text, re.MULTILINE)
    return int(m.group(1)) if m else -1


def parse_fdinfo_gpu(texts: list[str]) -> float:
    """Sum VRAM of distinct DRM clients from fdinfo texts (amdgpu/i915/xe/nouveau via drm-memory-* keys), in MB."""
    seen: set[str] = set()
    total_kib = 0.0
    for t in texts:
        cid = re.search(r"^drm-client-id:\s*(\d+)", t, re.MULTILINE)
        if not cid or cid.group(1) in seen:
            continue
        seen.add(cid.group(1))
        for m in re.finditer(r"^drm-(?:memory|total)-(vram|local)[^:]*:\s*(\d+)\s*(KiB|MiB|B)?", t, re.MULTILINE):
            n = float(m.group(2))
            unit = m.group(3) or "B"
            total_kib += n if unit == "KiB" else n * 1024 if unit == "MiB" else n / 1024
            break
    return round(total_kib / 1024, 1)


def _gpu_fdinfo(pid: int) -> float:
    d = PROC / str(pid) / "fdinfo"
    texts: list[str] = []
    try:
        for fd in os.listdir(d):
            t = _read(d / fd)
            if "drm-client-id" in t:
                texts.append(t)
    except OSError:
        return 0.0
    return parse_fdinfo_gpu(texts)


def parse_nvidia(text: str) -> dict[int, float]:
    """`nvidia-smi --query-compute-apps=pid,used_memory --format=csv,noheader,nounits` -> {pid: MB}."""
    out: dict[int, float] = {}
    for line in text.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 2 and parts[0].isdigit():
            try:
                out[int(parts[0])] = out.get(int(parts[0]), 0.0) + float(parts[1])
            except ValueError:
                continue
    return out


def _run(argv: list[str], timeout: float = CMD_TIMEOUT_S) -> str:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=True).stdout


def _uptime_s() -> float:
    try:
        return float(_read(PROC / "uptime").split()[0])
    except (IndexError, ValueError):
        return 0.0


def _list_pids() -> list[int]:
    try:
        return [int(n) for n in os.listdir(PROC) if n.isdigit()]
    except OSError:
        return []


def _cpu_ticks() -> dict[int, int]:
    out: dict[int, int] = {}
    for pid in _list_pids():
        st = parse_stat(_read(PROC / str(pid) / "stat"))
        if st:
            out[pid] = st[3]
    return out


def collect_procs(sample_s: float, warnings: list[str]) -> list[Proc]:
    hz = os.sysconf("SC_CLK_TCK")
    page_mb = os.sysconf("SC_PAGE_SIZE") / (1024 * 1024)
    t0 = _cpu_ticks()
    time.sleep(sample_s)
    uptime = _uptime_s()
    nvidia: dict[int, float] = {}
    if shutil.which("nvidia-smi"):
        try:
            nvidia = parse_nvidia(_run(["nvidia-smi", "--query-compute-apps=pid,used_memory",
                                        "--format=csv,noheader,nounits"]))
        except (OSError, subprocess.SubprocessError) as e:
            warnings.append(f"GPU (nvidia-smi) not measured: {type(e).__name__}")
    procs: list[Proc] = []
    for pid in _list_pids():
        base = PROC / str(pid)
        st = parse_stat(_read(base / "stat"))
        if not st:
            continue  # exited between listing and reading
        comm, ppid, tty_nr, ticks, start_ticks, rss_pages = st
        try:
            argv = (base / "cmdline").read_bytes().split(b"\0")
            argv = [a.decode(errors="replace") for a in argv if a]
        except OSError:
            argv = []
        try:
            exe_name = os.path.basename(os.readlink(base / "exe")).removesuffix(" (deleted)")
        except OSError:
            exe_name = ""
        dt = ticks - t0.get(pid, ticks)
        cgroup = _read(base / "cgroup")
        procs.append(Proc(
            pid=pid, ppid=ppid, uid=parse_uid(_read(base / "status")), name=comm, exe_name=exe_name,
            cmd=safe_cmd(argv) or comm, rss_mb=round(rss_pages * page_mb, 1),
            cpu_pct=round(100.0 * dt / hz / sample_s, 1) if sample_s > 0 else 0.0,
            age_s=max(0.0, uptime - start_ticks / hz), start_ticks=start_ticks,
            gpu_mb=nvidia.get(pid, 0.0) or _gpu_fdinfo(pid), tty=tty_nr != 0,
            unit=parse_service_unit(cgroup), desktop_app=is_desktop_app(cgroup), engine=jvm_engine(exe_name, argv),
        ))
    return procs


_MEM_UNITS = {"b": 1 / 1048576, "kb": 1 / 1000 / 1.048576, "kib": 1 / 1024, "mb": 1 / 1.048576, "mib": 1.0,
              "gb": 1000 / 1.048576, "gib": 1024.0, "tb": 1e6 / 1.048576, "tib": 1048576.0}


def mem_mb(text: str) -> float:
    """"123.4MiB / 30.2GiB" -> 123.4; unparsable -> 0."""
    m = re.match(r"\s*([\d.]+)\s*([a-zA-Z]+)", text or "")
    if not m or m.group(2).lower() not in _MEM_UNITS:
        return 0.0
    return round(float(m.group(1)) * _MEM_UNITS[m.group(2).lower()], 1)


def parse_docker(ps_text: str, stats_text: str, started_text: str, now: float) -> list[Container]:
    """Join `docker ps`, `docker stats` and `docker inspect` (StartedAt) outputs, tab separated."""
    stats: dict[str, tuple[float, float]] = {}
    for line in stats_text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            try:
                cpu = float(parts[2].strip().rstrip("%") or 0)
            except ValueError:
                cpu = 0.0
            stats[parts[0][:12]] = (mem_mb(parts[1]), cpu)
    started: dict[str, float | None] = {}
    auto_remove: dict[str, bool] = {}
    for line in started_text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            # unknown (column missing) counts as auto-remove: a stop must never be able to delete
            auto_remove[parts[0][:12]] = len(parts) < 3 or parts[2].strip().lower() != "false"
            ts = re.sub(r"\.\d+", "", parts[1].strip()).replace("Z", "+00:00")
            try:
                started[parts[0][:12]] = max(0.0, now - datetime.fromisoformat(ts).timestamp())
            except ValueError:
                started[parts[0][:12]] = None
    out: list[Container] = []
    for line in ps_text.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        cid = parts[0][:12]
        mem, cpu = stats.get(cid, (0.0, 0.0))
        out.append(Container(id=cid, name=parts[1], project=parts[2], image=parts[3], mem_mb=mem, cpu_pct=cpu,
                             age_s=started.get(cid), auto_remove=auto_remove.get(cid, True)))
    return out


def collect_containers(warnings: list[str], now: float) -> list[Container]:
    if not shutil.which("docker"):
        return []
    try:
        ps = _run(["docker", "ps", "--format",
                   '{{.ID}}\t{{.Names}}\t{{.Label "com.docker.compose.project"}}\t{{.Image}}'])
        ids = [line.split("\t")[0] for line in ps.splitlines() if line.strip()]
        if not ids:
            return []
        stats = _run(["docker", "stats", "--no-stream", "--format", "{{.ID}}\t{{.MemUsage}}\t{{.CPUPerc}}"], 60)
        started = _run(["docker", "inspect", "-f", "{{.Id}}\t{{.State.StartedAt}}\t{{.HostConfig.AutoRemove}}", *ids])
    except (OSError, subprocess.SubprocessError) as e:
        warnings.append(f"Docker not measured: {type(e).__name__} (is your user in the docker group?)")
        return []
    return parse_docker(ps, stats, started, now)


def _du_gb(path: Path, warnings: list[str]) -> float | None:
    if not path.exists():
        return None
    try:
        out = _run(["du", "-sx", "--block-size=1M", str(path)], 60)
        return round(int(out.split()[0]) / 1024, 1)
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        warnings.append(f"Disk size not measured: {scrub(str(path))}")
        return None


# Places that commonly grow. Report only: this program never deletes anything.
DISK_PLACES: list[tuple[str, str, str]] = [
    ("User cache", ".cache", "Regenerable by the apps that wrote it. Clear per app if you need space."),
    ("Trash", ".local/share/Trash", "Empty the trash in your file manager."),
    ("npm cache", ".npm", "'npm cache verify' keeps it healthy; 'npm cache clean --force' if you need space."),
    ("pip cache", ".cache/pip", "'pip cache purge' if you need space."),
]


def collect_disk(
    warnings: list[str], home: Path, du: Callable[[Path, list[str]], float | None] = _du_gb
) -> list[DiskEntry]:
    out: list[DiskEntry] = []
    for mount in ("/", str(home)):
        try:
            u = shutil.disk_usage(mount)
        except OSError:
            continue
        label = "Root filesystem" if mount == "/" else "Home filesystem"
        if mount != "/" and out and out[0].size_gb == round(u.free / 1e9, 1):
            continue  # same filesystem as /
        out.append(DiskEntry(label, scrub(mount), round(u.free / 1e9, 1),
                             f"{round(u.free / u.total * 100)}% free of {round(u.total / 1e9)} GB"))
    for label, rel, note in DISK_PLACES:
        gb = du(home / rel, warnings)
        if gb is not None and gb >= 0.1:
            out.append(DiskEntry(label, scrub(str(home / rel)), gb, note))
    if shutil.which("docker"):
        try:
            df = _run(["docker", "system", "df", "--format", "{{.Type}}\t{{.Size}}\t{{.Reclaimable}}"], 60)
            for line in df.splitlines():
                parts = line.split("\t")
                if len(parts) >= 3:
                    out.append(DiskEntry(f"Docker {parts[0].lower()}", "docker", round(mem_mb(parts[1]) / 1024, 1),
                                         f"reclaimable {parts[2]}. Review with 'docker system df -v'; "
                                         "remove only what you recognise."))
        except (OSError, subprocess.SubprocessError):
            warnings.append("Docker disk usage not measured")
    return out


def _meminfo() -> dict[str, float]:
    out: dict[str, float] = {}
    for line in _read(PROC / "meminfo").splitlines():
        m = re.match(r"(\w+):\s+(\d+)", line)
        if m:
            out[m.group(1)] = int(m.group(2)) / 1024
    return out


def _gpu_totals() -> dict[str, float]:
    for card in sorted(Path("/sys/class/drm").glob("card[0-9]*/device")):
        busy, used, total = card / "gpu_busy_percent", card / "mem_info_vram_used", card / "mem_info_vram_total"
        if used.exists():
            try:
                return {"gpu_busy_pct": float(_read(busy) or 0), "vram_used_mb": int(_read(used)) / 1048576,
                        "vram_total_mb": int(_read(total)) / 1048576}
            except ValueError:
                continue
    return {}


def ancestors_of(pid: int, ppid_of: dict[int, int]) -> frozenset[int]:
    out: set[int] = set()
    cur = ppid_of.get(pid, 0)
    while cur > 0 and cur not in out:
        out.add(cur)
        cur = ppid_of.get(cur, 0)
    return frozenset(out)


def snapshot(sample_s: float = 2.0, with_disk: bool = True) -> Snapshot:
    warnings: list[str] = []
    now = time.time()
    procs = collect_procs(sample_s, warnings)
    mi = _meminfo()
    load = os.getloadavg()
    totals = {
        "ram_total_mb": round(mi.get("MemTotal", 0)), "ram_available_mb": round(mi.get("MemAvailable", 0)),
        "swap_used_mb": round(mi.get("SwapTotal", 0) - mi.get("SwapFree", 0)), "cpu_count": os.cpu_count() or 1,
        "load_1m": round(load[0], 2), **{k: round(v) for k, v in _gpu_totals().items()},
    }
    me = os.getpid()
    return Snapshot(
        taken_at=now, my_uid=os.getuid(), my_pid=me,
        ancestors=ancestors_of(me, {p.pid: p.ppid for p in procs}),
        procs=procs, containers=collect_containers(warnings, now),
        disk=collect_disk(warnings, Path.home()) if with_disk else [], totals=totals, warnings=warnings,
    )


def jvm_engine(exe_name: str, argv: list[str]) -> str:
    """Known database inside a `java` process (comm/exe say only "java"). Returns one word, never arguments."""
    if exe_name != "java" and not (argv and os.path.basename(argv[0]) == "java"):
        return ""
    text = " ".join(argv).lower()
    return next((w for w in JVM_ENGINE_WORDS if w in text), "")


def parse_tcp_owner(table_text: str, local_port: int, remote_port: int) -> int | None:
    """Owner uid of the loopback socket (127.0.0.1:local_port -> 127.0.0.1:remote_port) in /proc/net/tcp text."""
    local = f"0100007F:{local_port:04X}"
    remote = f"0100007F:{remote_port:04X}"
    for line in table_text.splitlines()[1:]:
        cols = line.split()
        if len(cols) > 7 and cols[1] == local and cols[2] == remote:
            try:
                return int(cols[7])
            except ValueError:
                return None
    return None


def loopback_socket_uid(local_port: int, remote_port: int) -> int | None:
    """uid owning the 127.0.0.1:local_port -> 127.0.0.1:remote_port socket, None when not found.

    Server side: (client port, our port) = who connected to us. Client side: (server port, our port) = who listens."""
    return parse_tcp_owner(_read(PROC / "net" / "tcp"), local_port, remote_port)


def proc_identity(pid: int) -> tuple[int, int] | None:
    """(uid, start ticks) of a live pid, None if gone. Used to refuse acting on a reused pid."""
    st = parse_stat(_read(PROC / str(pid) / "stat"))
    if not st:
        return None
    return parse_uid(_read(PROC / str(pid) / "status")), st[4]
