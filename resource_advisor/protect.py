"""Protection rules: what is NEVER offered for stopping. Pure functions; evaluated in code, never by the model.

A process or container is protected when any rule below matches. The rules are deliberately broad: a false
"protected" costs a few hundred MB, a false "stoppable" can cost the user's session or unsaved work.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Mapping

from .model import Container, Proc

# Kernel, init, session, display, audio, input, network, desktop shell.
SYSTEM_NAMES = frozenset({
    "systemd", "init", "kthreadd", "dbus-daemon", "dbus-broker", "dbus-launch", "gnome-shell", "gnome-session",
    "gnome-session-binary", "gnome-session-service", "gnome-session-ctl", "mutter", "kwin", "kwin_wayland",
    "kwin_x11", "plasmashell", "ksmserver", "xfce4-session", "xfwm4", "Xwayland", "Xorg", "X", "gdm",
    "gdm-session-worker", "gdm-wayland-session", "gdm-x-session", "sddm", "lightdm",
    "pipewire", "pipewire-pulse", "wireplumber",
    "pulseaudio", "polkitd", "polkit-agent-helper-1", "polkit-gnome-authentication-agent-1", "NetworkManager",
    "wpa_supplicant", "sshd", "ssh-agent", "gpg-agent", "login", "agetty", "xdg-desktop-portal",
    "xdg-desktop-portal-gnome", "xdg-desktop-portal-gtk", "xdg-desktop-portal-kde", "xdg-document-portal",
    "xdg-permission-store", "ibus-daemon", "ibus-x11", "fcitx5", "at-spi-bus-launcher", "at-spi2-registryd",
    "gvfsd", "gvfs-udisks2-volume-monitor", "udisksd", "upowerd", "bluetoothd", "Xvfb", "dconf-service",
    "evolution-source-registry", "evolution-alarm-notify", "gnome-shell-calendar-server", "mutter-x11-frames",
    "dockerd", "containerd", "containerd-shim", "containerd-shim-runc-v2", "snapd", "flatpak-session-helper",
})
SYSTEM_PREFIXES = ("gsd-", "systemd-", "kworker", "gnome-keyring", "xdg-", "ibus-", "at-spi", "pipewire", "gvfs",
                   "tracker-", "localsearch", "evolution-", "goa-")

# Secrets and password managers.
SECRET_NAMES = frozenset({"keepassxc", "keepass2", "bitwarden", "1password", "op", "enpass", "seahorse",
                          "gnome-keyring-daemon", "kwalletd5", "kwalletd6", "secret-tool", "pass", "gopass", "vault",
                          "infisical", "proton-pass"})

# Programs that may hold unsaved work or a live conversation; the user must close them themselves.
UNSAVED_WORK_NAMES = frozenset({
    "code", "code-insiders", "codium", "cursor", "windsurf", "zed", "zeditor", "subl", "sublime_text", "gedit",
    "gnome-text-editor", "kate", "kwrite", "mousepad", "xed", "pluma", "vim", "nvim", "vi", "emacs", "nano", "micro",
    "helix", "hx", "idea", "pycharm", "webstorm", "clion", "goland", "rider", "studio", "android-studio",
    "soffice", "soffice.bin", "libreoffice", "oosplash", "gimp", "inkscape", "krita", "blender", "kdenlive",
    "shotcut", "obs", "audacity", "darktable", "thunderbird", "evolution", "geary",
    "bash", "zsh", "fish", "sh", "dash", "tmux", "tmux: server", "screen", "gnome-terminal-server", "ptyxis",
    "ptyxis-agent", "kgx", "konsole", "kitty", "alacritty", "wezterm", "wezterm-gui", "foot", "tilix", "terminator",
    "xterm",
})

# AI agent sessions: ending them (or their tool servers) loses work in progress.
AGENT_SESSION_NAMES = frozenset({"claude", "claude-desktop", "Claude", "codex", "aider", "gemini", "cursor-agent"})

# Database engines: a stop can lose unflushed writes, and they often need longer than the polite-quit wait.
DATABASE_NAMES = frozenset({"postgres", "postmaster", "mysqld", "mariadbd", "mongod", "redis-server", "valkey-server",
                            "clickhouse-server", "cockroach", "influxd", "etcd", "elasticsearch", "opensearch",
                            "memcached", "couchdb", "neo4j", "cassandra", "sqlservr", "beam.smp", "qdrant", "minio",
                            "milvus", "weaviate", "meilisearch", "typesense", "kafka", "zookeeper", "nats-server"})

# Programs that may be in the middle of writing a backup, restore or copy. Quiet CPU does not mean idle (they wait
# on disk or network), so they are never *suggested*; the user may still choose to stop them ("your call").
WRITER_NAMES = frozenset({"restic", "borg", "rsync", "rclone", "duplicity", "pg_dump", "pg_restore", "pg_basebackup",
                          "mysqldump", "mongodump", "mongorestore", "dd", "cp", "mv", "tar", "zstd", "xz", "gzip",
                          "ffmpeg", "apt", "apt-get", "dpkg", "snapd", "flatpak", "pip", "npm", "git"})


# Databases that run inside a JVM (`java` process): matched against the arguments in collect.jvm_engine.
JVM_ENGINE_WORDS = ("elasticsearch", "opensearch", "cassandra", "neo4j", "kafka", "zookeeper", "solr", "hbase")

# Words that mark a database in a container image name ("postgres:16", "timescale/timescaledb", ...).
# Same engines as DATABASE_NAMES (tests keep the two lists in step) plus image-only names.
DATABASE_IMAGE_WORDS = ("postgres", "mysql", "mariadb", "mongo", "redis", "valkey", "clickhouse", "cockroach", "influx",
                        "etcd", "elasticsearch", "opensearch", "memcached", "couchdb", "neo4j", "cassandra",
                        "timescale", "mssql", "rabbitmq", "kafka", "pgvector", "qdrant", "minio", "milvus",
                        "weaviate", "meilisearch", "typesense", "zookeeper", "nats")


def is_database_image(image: str) -> bool:
    return any(w in image.lower() for w in DATABASE_IMAGE_WORDS)


# Game launchers and games in progress (the user may be playing).
GAMING_NAMES = frozenset({"steam", "steamwebhelper", "gamescope", "lutris", "heroic", "wine", "wineserver",
                          "wine64-preloader", "proton"})

CONTAINER_SECRET_PATTERNS = ("*vault*", "*infisical*", "*secret*", "*bitwarden*", "*vaultwarden*", "*keycloak*",
                             "*authelia*", "*passbolt*", "*1password*", "*password*")

DEFAULT_MIN_AGE_S = 10 * 60


def _norm(name: str) -> str:
    return name.strip().lower()


def _matches_any(value: str, names: Iterable[str]) -> bool:
    v = _norm(value)
    return bool(v) and any(v == _norm(n) for n in names)


def process_protection(
    proc: Proc,
    *,
    my_uid: int,
    my_pid: int,
    ancestors: frozenset[int],
    session_descendants: frozenset[int],
    extra_names: Iterable[str] = (),
    min_age_s: float = DEFAULT_MIN_AGE_S,
) -> str:
    """Return why `proc` must never be offered, or "" when it may be offered."""
    if proc.pid <= 2 or proc.ppid == 2:
        return "kernel or init"
    if proc.uid == 0:
        return "runs as root"
    if proc.uid != my_uid:
        return "belongs to another user"
    if proc.pid == my_pid or proc.pid in ancestors:
        return "this program or its parent"
    names = (proc.name, proc.exe_name)
    if any(_matches_any(n, SYSTEM_NAMES) for n in names) or any(
        _norm(n).startswith(SYSTEM_PREFIXES) for n in names if n
    ):
        return "system / desktop session"
    if any(_matches_any(n, SECRET_NAMES) for n in names):
        return "password manager / secrets"
    if proc.unit:
        return f"background service {proc.unit} (manage it with systemctl --user, it may restart itself)"
    if any(_matches_any(n, AGENT_SESSION_NAMES) for n in names):
        return "AI agent session"
    if proc.pid in session_descendants:
        return "part of an AI agent session (its tools)"
    if any(_matches_any(n, UNSAVED_WORK_NAMES) for n in names):
        return "may hold unsaved work (editor, office, terminal)"
    if any(_matches_any(n, DATABASE_NAMES) for n in names) or proc.engine:
        return "database engine (stop it with its own tools so no writes are lost)"
    if any(_matches_any(n, GAMING_NAMES) for n in names):
        return "game or game launcher (close it in the app)"
    if extra_names and any(_matches_any(n, extra_names) for n in names):
        return "on your protected list"
    if proc.age_s < min_age_s:
        return f"started less than {int(min_age_s // 60)} min ago"
    return ""


def session_descendants(procs: Iterable[Proc]) -> frozenset[int]:
    """Pids below any AI agent session process (their tool servers, shells, browsers)."""
    plist = list(procs)
    children: dict[int, list[int]] = {}
    for p in plist:
        children.setdefault(p.ppid, []).append(p.pid)
    roots = [p.pid for p in plist
             if _matches_any(p.name, AGENT_SESSION_NAMES) or _matches_any(p.exe_name, AGENT_SESSION_NAMES)]
    out: set[int] = set()
    stack = list(roots)
    while stack:
        pid = stack.pop()
        for c in children.get(pid, ()):
            if c not in out:
                out.add(c)
                stack.append(c)
    return frozenset(out)


def container_protection(c: Container, extra_patterns: Iterable[str] = ()) -> str:
    """Return why container `c` must never be offered, or ""."""
    if c.auto_remove:
        return "started with --rm: docker would delete it on stop"
    fields = [_norm(c.name), _norm(c.project), _norm(c.image)]
    for pat in (*CONTAINER_SECRET_PATTERNS, *extra_patterns):
        p = _norm(pat)
        if any(f and fnmatch.fnmatchcase(f, p) for f in fields):
            return "secrets / password store" if pat in CONTAINER_SECRET_PATTERNS else "on your protected list"
    return ""


_HOME_RE = re.compile(r"/(?:home|Users)/[^/\s]+")


def scrub(text: str, extra: Mapping[str, str] | None = None) -> str:
    """Replace home directories with "~" (and any extra literal -> replacement) before text leaves the machine."""
    out = _HOME_RE.sub("~", text)
    for k, v in (extra or {}).items():
        if k:
            out = out.replace(k, v)
    return out


def is_writer(proc: Proc) -> bool:
    """Backup / copy / install program (see WRITER_NAMES)."""
    return _matches_any(proc.name, WRITER_NAMES) or _matches_any(proc.exe_name, WRITER_NAMES)
