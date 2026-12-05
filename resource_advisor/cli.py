"""Command line: open the UI (default), print a dry-run report, the login check, install / uninstall desktop files."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import subprocess
import sys
import time
import webbrowser

from . import __version__, audit, collect, config, desktop, llm, rules
from .model import PROTECTED, SUGGEST_STOP, Candidate


def _fmt_mb(v: float) -> str:
    return f"{v / 1024:.1f} GB" if v >= 1024 else f"{v:.0f} MB"


def text_report(cands: list[Candidate], totals: dict, warnings: list[str], show_protected: bool) -> str:
    lines = [f"Resource Advisor {__version__} - dry run, nothing is changed",
             f"RAM free {_fmt_mb(totals.get('ram_available_mb', 0))} of {_fmt_mb(totals.get('ram_total_mb', 0))}; "
             f"load {totals.get('load_1m')} on {totals.get('cpu_count')} cores",
             rules.memory_context(totals), ""]
    for c in cands:
        if c.verdict == PROTECTED and not show_protected:
            continue
        lines.append(f"[{c.verdict:12}] {c.label[:48]:48} {_fmt_mb(c.rss_mb):>9} {c.cpu_pct:6.1f}% CPU")
        lines.append(f"{'':15}{c.reason}")
        if c.llm_note:
            lines.append(f"{'':15}Claude: {c.llm_note}")
    hidden = sum(1 for c in cands if c.verdict == PROTECTED)
    if hidden and not show_protected:
        lines.append(f"\n{hidden} protected items hidden (--all to show).")
    lines += [f"warning: {w}" for w in warnings]
    return "\n".join(lines)


def _running_ui() -> str:
    """URL (with token fragment) of an already running UI of this user, or ""."""
    from .server import ui_url

    try:
        st = json.loads((audit.state_dir() / "ui.json").read_text(encoding="utf-8"))
        port, token = int(st["port"]), str(st["token"])
        if port <= 0 or not token:
            return ""
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn.connect()
        # the listener must be ours: after a crash another local user could have taken the old port
        my_port = conn.sock.getsockname()[1]
        if collect.loopback_socket_uid(port, my_port) != os.getuid():
            conn.close()
            return ""
        conn.request("GET", "/api/ping", headers={"Host": f"127.0.0.1:{port}", "X-Token": token})
        ok = conn.getresponse().status == 200
        conn.close()
        return ui_url(port, token) if ok else ""
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        return ""


def open_ui(open_browser: bool = True, port: int = 0, demo: bool = False) -> None:
    from . import server  # imported lazily: the report path does not need it

    existing = "" if demo else _running_ui()
    if existing:
        if open_browser:
            webbrowser.open(existing)
        print("Already running; opened it in the browser." if open_browser else "Already running.")
        return
    cfg = config.load()
    state = server.State(cfg, demo=demo)

    def ready(bound_port: int) -> None:
        url = server.ui_url(bound_port, state.token)
        if not demo:
            server.write_ui_state(bound_port, state.token)
        # the token is printed only when no browser is opened (--no-browser): it is this user's own terminal
        shown = url if not open_browser else f"http://127.0.0.1:{bound_port}/"
        print(f"Resource Advisor UI: {shown} (closes itself after 20 min without the page open)", flush=True)
        if open_browser:
            webbrowser.open(url)

    server.serve(state, port=port, on_ready=ready, on_exit=None if demo else server.clear_ui_state)


def login_check(cfg: config.Config) -> int:
    time.sleep(cfg.login_delay_s)  # let the session settle: everything is "young" right after login anyway
    snap = collect.snapshot(sample_s=3.0, with_disk=False)
    cands = rules.evaluate(snap, rules.Thresholds(min_age_s=cfg.min_age_minutes * 60), cfg.protect_names,
                           cfg.protect_containers)
    sug = [c for c in cands if c.verdict == SUGGEST_STOP]
    audit.log("login_check", suggestions=len(sug), mb=round(sum(c.rss_mb for c in sug)))
    if not sug:
        return 0
    title = f"Resource Advisor: {len(sug)} idle item(s), {_fmt_mb(sum(c.rss_mb for c in sug))}"
    body = ", ".join(c.label for c in sug[:4]) + (" ..." if len(sug) > 4 else "")
    if shutil.which("notify-send"):
        try:
            out = subprocess.run(["notify-send", "--app-name=Resource Advisor", "--action=open=Open",
                                  "--wait", title, body], capture_output=True, text=True, timeout=3600, check=False)
            if out.stdout.strip() == "open":
                open_ui()
        except (OSError, subprocess.SubprocessError):
            print(title, body)
    else:
        print(title, body)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="resource-advisor", description=__doc__)
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--report", action="store_true", help="print a dry-run report and exit (changes nothing)")
    ap.add_argument("--json", action="store_true", help="with --report: JSON output")
    ap.add_argument("--all", action="store_true", help="with --report: include protected items")
    ap.add_argument("--ask-claude", action="store_true", help="with --report: add the model's second opinion")
    ap.add_argument("--login", action="store_true", help="login check: notify if idle items exist")
    ap.add_argument("--no-browser", action="store_true", help="start the UI server without opening a browser")
    ap.add_argument("--demo", action="store_true", help="UI with synthetic data; stopping is disabled")
    ap.add_argument("--port", type=int, default=0, help="UI port (default: random free port)")
    ap.add_argument("--install", action="store_true", help="add login autostart, app-menu entry and desktop launcher")
    ap.add_argument("--no-autostart", action="store_true", help="with --install: skip the login check")
    ap.add_argument("--uninstall", action="store_true", help="remove the files --install created")
    ap.add_argument("--print-config-example", action="store_true", help="print an example config.json")
    a = ap.parse_args(argv)

    if a.print_config_example:
        print(f"# save as {config.config_path()}")
        print(json.dumps(config.EXAMPLE, indent=2))
        return 0
    if a.install:
        for p in desktop.install(autostart=not a.no_autostart):
            print(f"written: {p}")
        return 0
    if a.uninstall:
        for p in desktop.uninstall():
            print(f"removed: {p}")
        return 0
    cfg = config.load()
    if a.login:
        return login_check(cfg)
    if a.report:
        snap = collect.snapshot()
        cands = rules.evaluate(snap, rules.Thresholds(min_age_s=cfg.min_age_minutes * 60), cfg.protect_names,
                               cfg.protect_containers)
        warnings = snap.warnings + cfg.warnings
        if a.ask_claude and cfg.llm_enabled:
            res = llm.second_opinion(cands, cfg.model)
            llm.apply_advice(cands, res.get("advice", {}))
            if res.get("error"):
                warnings.append(res["error"])
        if a.json:
            print(json.dumps({"totals": snap.totals, "candidates": [c.to_json() for c in cands],
                              "disk": [d.__dict__ for d in snap.disk], "warnings": warnings}, indent=1, default=str))
        else:
            print(text_report(cands, snap.totals, warnings, a.all))
            for d in snap.disk:
                print(f"disk  {d.label:22} {d.size_gb:8.1f} GB  {d.path}  - {d.note}")
        return 0
    if a.demo:
        open_ui(open_browser=not a.no_browser, port=a.port, demo=True)
        return 0
    if sys.platform != "linux":
        print("Process measurement needs Linux (/proc) in v0.1.", file=sys.stderr)
        return 2
    open_ui(open_browser=not a.no_browser, port=a.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
