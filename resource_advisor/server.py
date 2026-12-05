"""Local web UI: a tiny HTTP server on 127.0.0.1 that only the page it served can talk to.

Gates: bind to loopback only; `Host` must be our own address (stops DNS rebinding); a per-run token embedded in the
served page must come back in `X-Token` on every API call (other sites cannot read the page, so cannot learn it);
cross-site `Origin` is refused; POST bodies must be JSON.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any

from . import __version__, audit, collect, llm, rules
from . import demo as demo_mod
from .actions import Actions
from .config import Config
from .model import Candidate, Snapshot

IDLE_SHUTDOWN_S = 20 * 60
MAX_BODY = 64 * 1024


def _refuse_signal(pid: int, sig: int) -> None:
    raise PermissionError("demo mode")


class State:
    def __init__(self, cfg: Config, snapshot_fn=collect.snapshot, demo: bool = False) -> None:
        self.cfg = cfg
        self.token = secrets.token_urlsafe(24)
        self.snapshot_fn = demo_mod.snapshot if demo else snapshot_fn
        self.lock = threading.Lock()
        self.snap: Snapshot | None = None
        self.cands: list[Candidate] = []
        self.last_seen = time.time()
        if demo:  # nothing can be signalled or stopped: every target counts as already gone
            self.actions = Actions(fresh=self.fresh, identity=lambda pid: None, send_signal=_refuse_signal,
                                   docker_stop=lambda cid: False)
        else:
            self.actions = Actions(fresh=self.fresh, identity=collect.proc_identity)

    def thresholds(self) -> rules.Thresholds:
        return rules.Thresholds(min_age_s=self.cfg.min_age_minutes * 60)

    def evaluate(self, snap: Snapshot) -> list[Candidate]:
        return rules.evaluate(snap, self.thresholds(), self.cfg.protect_names, self.cfg.protect_containers)

    def fresh(self) -> tuple[Snapshot, list[Candidate]]:
        snap = self.snapshot_fn(sample_s=0.5, with_disk=False)
        return snap, self.evaluate(snap)

    def refresh(self) -> None:
        snap = self.snapshot_fn(sample_s=2.0, with_disk=True)
        cands = self.evaluate(snap)
        llm.apply_advice(cands, self.actions.llm_advice)
        with self.lock:
            self.snap, self.cands = snap, cands

    def report(self) -> dict[str, Any]:
        if self.snap is None:
            self.refresh()
        snap = self.snap
        if snap is None:
            raise RuntimeError("snapshot failed")
        return {
            "version": __version__, "taken_at": snap.taken_at, "totals": snap.totals,
            "memory_context": rules.memory_context(snap.totals),
            "candidates": [c.to_json() for c in self.cands],
            "disk": [asdict(d) for d in snap.disk],
            "warnings": snap.warnings + self.cfg.warnings,
            "llm": {"available": self.cfg.llm_enabled and llm.available(), "model": self.cfg.model},
        }

    def advice(self) -> dict[str, Any]:
        if not self.cfg.llm_enabled:
            return {"error": "Second opinion is turned off in the config."}
        if self.snap is None:
            self.refresh()
        res = llm.second_opinion(self.cands, self.cfg.model)
        self.actions.llm_advice = res.get("advice", {})
        llm.apply_advice(self.cands, self.actions.llm_advice)
        return res


def make_handler(state: State, port_ref: list[int]):
    class Handler(BaseHTTPRequestHandler):
        server_version = "resource-advisor"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            return  # quiet; actions go to the audit log

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj, default=str).encode(), "application/json")

        def _host_ok(self) -> bool:
            port = port_ref[0]
            return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

        def _api_ok(self) -> bool:
            if not secrets.compare_digest(self.headers.get("X-Token", ""), state.token):
                return False
            origin = self.headers.get("Origin")
            port = port_ref[0]
            return origin in (None, f"http://127.0.0.1:{port}", f"http://localhost:{port}")

        def do_GET(self) -> None:
            state.last_seen = time.time()
            if not self._host_ok():
                return self._json(403, {"error": "bad host"})
            path = self.path.split("?")[0]
            if path == "/":
                page = resources.files("resource_advisor").joinpath("ui.html").read_text(encoding="utf-8")
                return self._send(200, page.replace("__TOKEN__", state.token).encode(), "text/html; charset=utf-8")
            if not self._api_ok():
                return self._json(403, {"error": "forbidden"})
            if path == "/api/report":
                if "refresh=1" in self.path:
                    state.refresh()
                return self._json(200, state.report())
            if path == "/api/audit":
                return self._json(200, {"entries": audit.tail(30)})
            if path == "/api/ping":
                return self._json(200, {"ok": True})
            return self._json(404, {"error": "not found"})

        def do_POST(self) -> None:
            state.last_seen = time.time()
            if not self._host_ok() or not self._api_ok():
                return self._json(403, {"error": "forbidden"})
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._json(415, {"error": "json only"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if n > MAX_BODY:
                    return self._json(413, {"error": "too large"})
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._json(400, {"error": "bad json"})
            path = self.path.split("?")[0]
            if path == "/api/advice":
                return self._json(200, state.advice())
            if path == "/api/preview":
                ids = body.get("ids")
                if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                    return self._json(400, {"error": "ids must be a list of strings"})
                return self._json(200, state.actions.preview(ids))
            if path in ("/api/stop", "/api/force"):
                plan_id = body.get("plan_id")
                if not isinstance(plan_id, str) or body.get("confirm") is not True:
                    return self._json(400, {"error": "plan_id and confirm:true required"})
                fn = state.actions.execute if path == "/api/stop" else state.actions.force
                res = fn(plan_id)
                state.snap = None  # next report is fresh
                return self._json(200, res)
            return self._json(404, {"error": "not found"})

    return Handler


def serve(state: State, port: int = 0, on_ready=None) -> None:
    port_ref = [0]
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state, port_ref))
    port_ref[0] = httpd.server_address[1]

    def watchdog() -> None:
        while True:
            time.sleep(30)
            if time.time() - state.last_seen > IDLE_SHUTDOWN_S:
                httpd.shutdown()
                return

    threading.Thread(target=watchdog, daemon=True).start()
    if on_ready:
        on_ready(f"http://127.0.0.1:{port_ref[0]}/")
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
