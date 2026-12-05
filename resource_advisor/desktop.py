"""Desktop integration (freedesktop.org): login autostart entry, app-menu entry, desktop launcher. Only writes the
three .desktop files and the icon; uninstall removes exactly those files and nothing else."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

APP_ID = "resource-advisor"
ICON_SVG = "\n".join([
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">',
    '<rect x="4" y="4" width="56" height="56" rx="12" fill="#2557d6"/>',
    '<rect x="14" y="34" width="8" height="18" rx="2" fill="#fff"/>',
    '<rect x="28" y="24" width="8" height="28" rx="2" fill="#fff"/>',
    '<rect x="42" y="14" width="8" height="38" rx="2" fill="#ffd166"/>',
    "</svg>", "",
])


def _data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")


def _config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")


def desktop_dir() -> Path | None:
    try:
        out = subprocess.run(["xdg-user-dir", "DESKTOP"], capture_output=True, text=True, timeout=5, check=True)
        p = Path(out.stdout.strip())
        if p.is_dir() and p != Path.home():
            return p
    except (OSError, subprocess.SubprocessError):
        pass
    p = Path.home() / "Desktop"
    return p if p.is_dir() else None


def exec_quote(arg: str) -> str:
    """Quote one Exec= argument per the freedesktop Desktop Entry spec (not POSIX shell rules)."""
    if re.fullmatch(r"[A-Za-z0-9_/.+:=@,-]+", arg):
        return arg
    inner = re.sub(r'(["`$\\])', r"\\\1", arg)  # escape " ` $ \ inside double quotes
    quoted = f'"{inner}"'.replace("%", "%%")
    return quoted.replace("\\", "\\\\")  # the whole value is also a string: each backslash is written twice


def entry(exec_args: str, name: str, comment: str, icon: Path, autostart: bool = False) -> str:
    exe = exec_quote(sys.executable)
    lines = [
        "[Desktop Entry]", "Type=Application", f"Name={name}", f"Comment={comment}",
        f"Exec={exe} -m resource_advisor {exec_args}".rstrip(), f"Icon={icon}", "Terminal=false",
        "Categories=System;Monitor;",
    ]
    if autostart:
        lines += ["X-GNOME-Autostart-enabled=true", "X-GNOME-Autostart-Delay=30", "NoDisplay=true"]
    return "\n".join(lines) + "\n"


def icon_path() -> Path:
    return _data_home() / "icons" / "hicolor" / "scalable" / "apps" / f"{APP_ID}.svg"


def paths() -> dict[str, Path | None]:
    d = desktop_dir()
    return {
        "icon": icon_path(),
        "menu": _data_home() / "applications" / f"{APP_ID}.desktop",
        "autostart": _config_home() / "autostart" / f"{APP_ID}.desktop",
        "launcher": d / f"{APP_ID}.desktop" if d else None,
    }


def install(autostart: bool = True, launcher: bool = True) -> list[str]:
    p = paths()
    done: list[str] = []
    icon = icon_path()
    icon.parent.mkdir(parents=True, exist_ok=True)
    icon.write_text(ICON_SVG, encoding="utf-8")
    ui = entry("", "Resource Advisor", "See what uses RAM/CPU/GPU and decide what to stop", icon)
    targets: list[tuple[Path | None, str]] = [(p["menu"], ui)]
    if launcher:
        targets.append((p["launcher"], ui))
    if autostart:
        targets.append((p["autostart"], entry("--login", "Resource Advisor (login check)",
                                              "Checks resources after login and notifies you", icon, autostart=True)))
    for path, text in targets:
        if path is None:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
        done.append(str(path))
    if launcher and p["launcher"] is not None and shutil.which("gio"):
        # GNOME shows desktop launchers as runnable only when marked trusted
        subprocess.run(["gio", "set", str(p["launcher"]), "metadata::trusted", "true"],
                       capture_output=True, check=False)
    return done


def uninstall() -> list[str]:
    removed: list[str] = []
    for path in paths().values():
        if path is not None and path.is_file() and path.name.startswith(APP_ID):
            path.unlink()  # only our own .desktop / icon files, by exact name
            removed.append(str(path))
    return removed
