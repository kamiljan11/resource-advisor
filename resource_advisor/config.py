"""User settings in ~/.config/resource-advisor/config.json. Settings can only ADD protection, never remove the
built-in protected lists."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .llm import DEFAULT_MODEL


def config_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "resource-advisor" / "config.json"


@dataclass
class Config:
    protect_names: list[str] = field(default_factory=list)  # extra program names never offered
    protect_containers: list[str] = field(default_factory=list)  # extra glob patterns (name / project / image)
    model: str = DEFAULT_MODEL
    llm_enabled: bool = True
    min_age_minutes: float = 10.0
    login_delay_s: float = 90.0
    warnings: list[str] = field(default_factory=list)
    # True when the file exists but could not be read as intended: the user's own protection may be missing, so
    # stopping is disabled until it is fixed (fail closed). The report still works.
    broken: bool = False


KNOWN_KEYS = frozenset({"protect_names", "protect_containers", "model", "llm_enabled", "min_age_minutes",
                        "login_delay_s"})


def _protect_list(cfg: Config, raw: dict, key: str) -> list[str]:
    v = raw.get(key, [])
    if isinstance(v, str):
        cfg.warnings.append(f"config: {key} should be a list; using [{v!r}]")
        return [v]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        cfg.warnings.append(f"config: {key} must be a list of strings: stopping is disabled until you fix it")
        cfg.broken = True
        return []
    return list(v)


def load(path: Path | None = None) -> Config:
    p = path or config_path()
    cfg = Config()
    if not p.exists():
        return cfg
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("top level must be an object")
    except (OSError, ValueError) as e:
        cfg.warnings.append(f"config unreadable ({type(e).__name__}): stopping is disabled until you fix {p}")
        cfg.broken = True
        return cfg
    for key in sorted(set(raw) - KNOWN_KEYS):
        # a typo such as "protect_container" would silently drop the user's own protection: fail closed
        cfg.warnings.append(f"config: unknown key {key!r} (typo?): stopping is disabled until you fix it")
        cfg.broken = True
    cfg.protect_names = _protect_list(cfg, raw, "protect_names")
    cfg.protect_containers = _protect_list(cfg, raw, "protect_containers")
    if isinstance(raw.get("model"), str) and raw["model"].strip():
        cfg.model = raw["model"].strip()
    if isinstance(raw.get("llm_enabled"), bool):
        cfg.llm_enabled = raw["llm_enabled"]
    # a smaller minimum age than the default is refused: settings may only make things safer
    try:
        cfg.min_age_minutes = max(10.0, float(raw.get("min_age_minutes", 10.0)))
    except (TypeError, ValueError):
        cfg.warnings.append("min_age_minutes is not a number: using 10")
    try:
        cfg.login_delay_s = max(0.0, float(raw.get("login_delay_s", 90.0)))
    except (TypeError, ValueError):
        cfg.warnings.append("login_delay_s is not a number: using 90")
    return cfg


EXAMPLE = {
    "protect_names": ["my-sync-client"],
    "protect_containers": ["*prod*", "my-database"],
    "model": DEFAULT_MODEL,
    "llm_enabled": True,
    "min_age_minutes": 10,
    "login_delay_s": 90,
}
