# ADR-0001: Local web UI, Python standard library only

Date: 2026-12-05. Status: accepted.

## Context
A desktop helper for strangers to install in minutes, Linux/GNOME first. It must show a table with reasons, per-item
selection and a confirmation dialog, and run a short check at login.

## Options
1. GTK app (PyGObject) with a tray icon: native look, but GNOME has no tray without an extension and PyGObject is a
   system package that pip cannot always install.
2. Electron / Tauri: rich UI, but a heavy toolchain and runtime for a small tool.
3. **Python stdlib HTTP server on 127.0.0.1 + one HTML page opened in the default browser.**
4. Terminal UI (curses): no browser needed, but a confirmation dialog and long reasons read poorly.

## Decision
Option 3. Zero dependencies, any browser, easy to test (the server is plain functions), cross-platform except the
collector. Login integration is a freedesktop autostart entry plus `notify-send`.

## Consequences
- The local API needs web-style protection: loopback bind, same-user peer check (`/proc/net/tcp`), Host check,
  per-run token passed in the URL fragment (kept in a 0600 `ui.json` for reopening, never inside the page), Origin
  check, rate-limited refusal log (done, tested).
- The server exits after 20 minutes without the page, so it costs nothing while closed.
- A future native shell (tray) can reuse `server.py` unchanged.
