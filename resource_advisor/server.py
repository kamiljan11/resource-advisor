"""Local web UI: a tiny HTTP server on 127.0.0.1 that only the page it served can talk to.

Gates, all checked on every request:
- bind to loopback only, and the connecting socket must belong to our own uid (read from /proc/net/tcp), so other
  local users cannot talk to it at all;
- `Host` must be our own address (stops DNS rebinding);
- a per-run token must come back in `X-Token` on every API call. The page itself does not contain it: the launcher
  passes it in the URL fragment (never sent over HTTP) and keeps it in a 0600 state file for reopening;
- cross-site `Origin` is refused; POST bodies must be JSON.
Every refusal is written to the audit log.
"""

from __future__ import annotations

import json
import os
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
REFUSAL_LOG_EVERY_S = 10.0  # at most one refusal line per 10 s; the rest are counted, so probes cannot flood the log


class RefusalLog:
    def __init__(self, clock=time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._last = 0.0
        self._suppressed = 0

    def record(self, why: str, path: str) -> bool:
        """Write the refusal unless one was written in the last REFUSAL_LOG_EVERY_S; returns whether it wrote."""
        with self._lock:
            now = self._clock()
            if now - self._last < REFUSAL_LOG_EVERY_S:
                self._suppressed += 1
                return False
            suppressed, self._suppressed, self._last = self._suppressed, 0, now
        audit.log("refuse", reason=f"http {why}", path=path[:80], similar_refusals_not_logged=suppressed)
        return True


def _peer_is_me(client_ip: str, client_port: int, server_port: int) -> bool:
    # /proc/net/tcp lookups below are for 127.0.0.1 only; any other source address (127.0.0.2, ...) is refused, or
    # another user could reuse the port number of our browser's connection from a different loopback address
    if client_ip != "127.0.0.1":
        return False
    return collect.loopback_socket_uid(client_port, server_port) == os.getuid()


def _refuse_signal(pid: int, sig: int) -> None:
    raise PermissionError("demo mode")


class State:
    def __init__(self, cfg: Config, snapshot_fn=collect.snapshot, demo: bool = False,
                 peer_check=_peer_is_me) -> None:
        self.cfg = cfg
        self.token = secrets.token_urlsafe(24)
        self.snapshot_fn = demo_mod.snapshot if demo else snapshot_fn
        self.peer_check = peer_check
        self.refusals = RefusalLog()
        self.lock = threading.Lock()
        self.llm_lock = threading.Lock()  # one model call at a time: each costs subscription quota and minutes
        self.snap: Snapshot | None = None
        self.cands: list[Candidate] = []
        self.last_seen = time.time()
        if demo:  # nothing can be signalled or stopped: every target counts as already gone
            self.actions = Actions(fresh=self.fresh, identity=lambda pid: None, send_signal=_refuse_signal,
                                   docker_stop=lambda cid: False)
        else:
            self.actions = Actions(fresh=self.fresh, identity=collect.proc_identity)
        if cfg.broken:
            self.actions.disabled_reason = ("Stopping is disabled: your config file could not be read as intended "
                                            "(see warnings at the top). Fix it and reopen the app.")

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
        if not self.llm_lock.acquire(blocking=False):
            return {"error": "Claude is already looking at this list; wait for that answer."}
        try:
            if self.snap is None:
                self.refresh()
            res = llm.second_opinion(self.cands, self.cfg.model)
            self.actions.llm_advice = res.get("advice", {})
            llm.apply_advice(self.cands, self.actions.llm_advice)
            return res
        finally:
            self.llm_lock.release()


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

        def _deny(self, code: int, why: str) -> None:
            state.refusals.record(why, self.path.split("?")[0])
            self._json(code, {"error": why})

        def _host_ok(self) -> bool:
            port = port_ref[0]
            if not state.peer_check(self.client_address[0], self.client_address[1], port):
                return False
            return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

        def _api_ok(self) -> bool:
            sent = self.headers.get("X-Token", "").encode("utf-8", "surrogateescape")
            if not secrets.compare_digest(sent, state.token.encode()):
                return False
            origin = self.headers.get("Origin")
            port = port_ref[0]
            return origin in (None, f"http://127.0.0.1:{port}", f"http://localhost:{port}")

        def do_GET(self) -> None:
            if not self._host_ok():
                return self._deny(403, "bad host or other user")
            path = self.path.split("?")[0]
            if path == "/":
                state.last_seen = time.time()
                page = resources.files("resource_advisor").joinpath("ui.html").read_bytes()
                return self._send(200, page, "text/html; charset=utf-8")
            if not self._api_ok():
                return self._deny(403, "forbidden")
            state.last_seen = time.time()  # only our own page keeps the server alive, not refused probes
            if path == "/api/report":
                try:
                    if "refresh=1" in self.path:
                        state.refresh()
                    return self._json(200, state.report())
                except Exception as e:  # report must never take the server down; reason goes to the page
                    audit.log("error", where="report", error=type(e).__name__)
                    return self._json(500, {"error": f"measuring failed ({type(e).__name__}); try Refresh"})
            if path == "/api/audit":
                return self._json(200, {"entries": audit.tail(30)})
            if path == "/api/ping":
                return self._json(200, {"ok": True})
            return self._json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if not self._host_ok() or not self._api_ok():
                return self._deny(403, "forbidden")
            state.last_seen = time.time()
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._deny(415, "json only")
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if n < 0 or n > MAX_BODY:
                    return self._deny(413, "bad body size")
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._json(400, {"error": "bad json"})
            try:
                return self._route_post(self.path.split("?")[0], body)
            except Exception as e:  # never leave the page hanging; nothing half-done is hidden: actions log themselves
                audit.log("error", where="post", error=type(e).__name__)
                return self._json(500, {"error": f"internal error ({type(e).__name__}); refresh and try again"})

        def _route_post(self, path: str, body: dict) -> None:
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


def write_ui_state(port: int, token: str) -> None:
    """Remember the running UI (port + token) for reopening; readable by this user only."""
    path = audit.private_state_dir() / "ui.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"port": port, "token": token}, f)
    os.chmod(path, 0o600)


def ui_url(port: int, token: str) -> str:
    return f"http://127.0.0.1:{port}/#t={token}"


def clear_ui_state() -> None:
    """Blank the key when the server exits (overwritten, not deleted: the app has no delete path)."""
    write_ui_state(0, "")


def serve(state: State, port: int = 0, on_ready=None, on_exit=None) -> None:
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
        on_ready(port_ref[0])
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        if on_exit:
            on_exit()
