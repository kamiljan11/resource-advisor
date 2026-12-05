# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions: [SemVer](https://semver.org/).

## [0.1.0] - 2026-12-05
### Added
- Collector: per-process RAM / CPU / GPU (AMD/Intel fdinfo, NVIDIA), Docker stacks, disk report.
- Deterministic rules with a plain-language reason per item; protected lists enforced in code.
- Local web UI: per-item selection, "Select all suggested", preview + confirm, SIGTERM then optional SIGKILL,
  `docker stop` only, audit log.
- Optional second opinion via Claude Code CLI (`claude-fable-5-2`, subscription login, no tools).
- Login check with one desktop notification; app-menu entry and desktop launcher.
