"""Second opinion from Claude through the Claude Code CLI, on the user's own login (subscription), never a paid key.

The model sees only labels, sizes, ages and the rule verdicts. Its answer is parsed as data and can only make items
MORE cautious: it cannot add items, cannot un-protect anything, and cannot turn "review" into "suggest stop".
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from typing import Any

from . import audit
from .model import CAUTION_ORDER, PROTECTED, Candidate
from .protect import scrub

DEFAULT_MODEL = "claude-fable-5-2"
TIMEOUT_S = 180
ALLOWED_VERDICTS = frozenset(CAUTION_ORDER)

PROMPT = """You are a careful Linux desktop assistant. Below is a JSON list of running apps and container stacks with a
verdict from deterministic rules: suggest_stop, review, keep, protected. For each item give your own verdict and one
short sentence why. Be conservative: if an item could be something the user is working with (a database with unsaved
state, a sync client, a game, a recording, a model server in use), say "review" or "keep".
Reply with JSON only, no prose, in this shape:
{"advice": [{"id": "<id from the list>", "verdict": "suggest_stop|review|keep|protected", "note": "<one sentence>"}]}

ITEMS:
"""


def available() -> bool:
    return shutil.which("claude") is not None


def build_items(cands: list[Candidate]) -> list[dict[str, Any]]:
    return [{"id": c.id, "label": scrub(c.label), "kind": c.kind, "rules_verdict": c.verdict,
             "ram_mb": round(c.rss_mb), "cpu_pct": c.cpu_pct, "gpu_mb": round(c.gpu_mb),
             "age_h": None if c.age_s is None else round(c.age_s / 3600, 1)}
            for c in cands if c.verdict != PROTECTED]


def _extract_json(text: str) -> Any:
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in model output")
    return json.loads(text[start:end + 1])


def validate_advice(raw: Any, cands: list[Candidate]) -> dict[str, dict[str, str]]:
    """Keep only advice for known, non-protected ids, with a known verdict, never less cautious than the rules."""
    by_id = {c.id: c for c in cands}
    out: dict[str, dict[str, str]] = {}
    entries = raw.get("advice", []) if isinstance(raw, dict) else []
    for e in entries if isinstance(entries, list) else []:
        if not isinstance(e, dict):
            continue
        cid, verdict, note = e.get("id"), e.get("verdict"), e.get("note", "")
        c = by_id.get(cid) if isinstance(cid, str) else None
        if c is None or c.verdict == PROTECTED or verdict not in ALLOWED_VERDICTS:
            continue
        # the model may only move to the right on the caution scale
        final = verdict if CAUTION_ORDER.index(verdict) >= CAUTION_ORDER.index(c.verdict) else c.verdict
        out[c.id] = {"verdict": final, "note": str(note)[:300]}
    return out


def _run_claude(prompt: str, model: str) -> str:
    env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")}
    with tempfile.TemporaryDirectory(prefix="resource-advisor-") as cwd:  # empty cwd: no project files in context
        proc = subprocess.run(
            ["claude", "-p", "--model", model, "--output-format", "json", "--tools", "",
             "--no-session-persistence", "--strict-mcp-config"],
            input=prompt, capture_output=True, text=True, timeout=TIMEOUT_S, env=env, cwd=cwd, check=False,
        )
    if proc.returncode != 0:
        raise RuntimeError(f"claude exited {proc.returncode}: {proc.stderr.strip()[:200]}")
    envelope = json.loads(proc.stdout)
    if envelope.get("is_error"):
        raise RuntimeError(f"claude error: {str(envelope.get('result'))[:200]}")
    return str(envelope.get("result", ""))


def second_opinion(cands: list[Candidate], model: str = DEFAULT_MODEL,
                   runner: Callable[[str, str], str] = _run_claude) -> dict[str, Any]:
    items = build_items(cands)
    if not items:
        return {"advice": {}, "note": "nothing to ask about"}
    if runner is _run_claude and not available():
        return {"advice": {},
                "error": "Claude Code CLI not found: rules only. Install it and run `claude` once to log in."}
    try:
        text = runner(PROMPT + json.dumps(items, ensure_ascii=False), model)
        advice = validate_advice(_extract_json(text), cands)
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as e:
        audit.log("llm", model=model, ok=False, error=f"{type(e).__name__}: {str(e)[:200]}")
        return {"advice": {}, "error": f"Second opinion failed ({type(e).__name__}). Rules still apply."}
    audit.log("llm", model=model, ok=True, items=len(items), advised=len(advice))
    return {"advice": advice}


def apply_advice(cands: list[Candidate], advice: dict[str, dict[str, str]]) -> None:
    for c in cands:
        a = advice.get(c.id)
        if a and c.verdict != PROTECTED:
            c.llm_note = a["note"]
            if CAUTION_ORDER.index(a["verdict"]) > CAUTION_ORDER.index(c.verdict):
                c.verdict = a["verdict"] if a["verdict"] != PROTECTED else "keep"
                c.reason = f"{c.reason} Claude advises caution."
