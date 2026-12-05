"""Regression tests for findings of the first multi-department review (data loss, desktop files, CLI output)."""

from __future__ import annotations

import dataclasses

from resource_advisor import cli, desktop, rules
from resource_advisor.model import PROTECTED, REVIEW, SUGGEST_STOP

from .conftest import container, proc, snap


def _one(cands, kind):
    return next(c for c in cands if c.kind == kind)


def test_container_started_with_rm_is_never_offered():
    # `docker stop` on an --rm container makes docker delete it: that would break the no-delete rule
    c = dataclasses.replace(container("scratch", "tmpjob", mem=900, age_h=30), auto_remove=True)
    cand = _one(rules.evaluate(snap([], [c])), "stack")
    assert cand.verdict == PROTECTED and "--rm" in cand.reason


def test_database_process_is_protected():
    cands = rules.evaluate(snap([proc("postgres", rss=2000, age_h=48)]))
    assert cands[0].verdict == PROTECTED and "database" in cands[0].reason


def test_stack_with_unknown_start_time_is_only_review():
    members = [container("a-web", "shop", mem=400), container("a-db", "shop", mem=400, age_h=None)]
    cand = _one(rules.evaluate(snap([], members)), "stack")
    assert cand.verdict == REVIEW and "unknown" in cand.reason


def test_stack_age_is_the_youngest_member():
    # one member restarted 1 h ago: the stack is in use, not idle for 30 h
    members = [container("b-web", "blog", mem=400, age_h=30), container("b-db", "blog", mem=400, age_h=1)]
    cand = _one(rules.evaluate(snap([], members)), "stack")
    assert cand.verdict != SUGGEST_STOP and cand.age_s == 3600


def test_idle_database_stack_mentions_clean_shutdown():
    members = [container("c-web", "old", mem=400, image="nginx:1"), container("c-db", "old", mem=400)]
    cand = _one(rules.evaluate(snap([], members)), "stack")
    assert cand.verdict == SUGGEST_STOP and "60 s" in cand.reason


def test_exec_quote_follows_desktop_entry_spec():
    assert desktop.exec_quote("/usr/bin/python3") == "/usr/bin/python3"
    assert desktop.exec_quote("/opt/my env/python") == '"/opt/my env/python"'
    # quoting level: \$ \" \\ ; then %% ; then the string level doubles every backslash
    assert desktop.exec_quote('/x/$H"q\\z%') == '"/x/\\\\$H\\\\"q\\\\\\\\z%%"'


def test_install_and_uninstall_touch_only_own_files(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    desk = tmp_path / "Desktop"
    desk.mkdir()
    neighbour = desk / "other-app.desktop"
    neighbour.write_text("[Desktop Entry]\n")
    monkeypatch.setattr(desktop, "desktop_dir", lambda: desk)
    monkeypatch.setattr(desktop.shutil, "which", lambda name: None)  # no gio call in tests
    done = desktop.install()
    assert len(done) == 3
    auto = (tmp_path / "config" / "autostart" / f"{desktop.APP_ID}.desktop").read_text()
    assert "--login" in auto and "Exec=" in auto
    removed = desktop.uninstall()
    assert len(removed) == 4  # 3 entries + icon
    assert neighbour.exists() and not (desk / f"{desktop.APP_ID}.desktop").exists()


def test_text_report_hides_protected_unless_asked():
    cands = rules.evaluate(snap([proc("gnome-shell", rss=900), proc("old-tool", rss=900, age_h=30)]))
    totals = {"ram_total_mb": 16000, "ram_available_mb": 4000, "load_1m": 1.0, "cpu_count": 8}
    short = cli.text_report(cands, totals, ["w1"], show_protected=False)
    full = cli.text_report(cands, totals, [], show_protected=True)
    assert "dry run" in short and "gnome-shell" not in short and "protected items hidden" in short
    assert "warning: w1" in short and "gnome-shell" in full


def test_database_vocabularies_stay_in_step():
    from resource_advisor import protect

    # process names whose image word differs (sqlservr -> mssql, beam.smp -> rabbitmq)
    daemons = {"postmaster", "mysqld", "mariadbd", "mongod", "influxd", "sqlservr", "beam.smp", "nats"}
    engines = {n.removesuffix("-server") for n in protect.DATABASE_NAMES} - daemons
    assert engines <= set(protect.DATABASE_IMAGE_WORDS)
    for image in ("timescale/timescaledb:latest-pg16", "bitnami/kafka:3", "mcr.microsoft.com/mssql/server:2022"):
        assert protect.is_database_image(image)
    assert not protect.is_database_image("nginx:1")


def test_refusal_log_is_rate_limited(tmp_path, monkeypatch):
    from resource_advisor import audit, server

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    now = [1000.0]
    log = server.RefusalLog(clock=lambda: now[0])
    written = [log.record("forbidden", "/api/report") for _ in range(500)]
    assert written.count(True) == 1
    now[0] += server.REFUSAL_LOG_EVERY_S
    assert log.record("forbidden", "/x")
    entries = audit.tail()
    assert len(entries) == 2 and entries[-1]["similar_refusals_not_logged"] == 499
    f = tmp_path / "resource-advisor" / "audit.jsonl"
    assert f.stat().st_mode & 0o777 == 0o600


def test_more_database_engines_are_protected():
    for name in ("sqlservr", "beam.smp", "qdrant", "minio"):
        cands = rules.evaluate(snap([proc(name, rss=900, age_h=5)]))
        assert cands[0].verdict == PROTECTED, name
    from resource_advisor import protect

    assert protect.is_database_image("pgvector/pgvector:pg16")


def test_backup_or_copy_programs_are_never_suggested():
    for name in ("restic", "pg_restore", "rsync"):
        cand = rules.evaluate(snap([proc(name, rss=900, age_h=5)]))[0]
        assert cand.verdict == REVIEW and "mid-write" in cand.reason, name


def test_state_permissions_are_tightened_on_existing_install(tmp_path, monkeypatch):
    import os

    from resource_advisor import audit

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    d = tmp_path / "resource-advisor"
    d.mkdir()  # default umask: looser than 0700, as an older install left it
    log = d / "audit.jsonl"
    log.write_text("")
    os.chmod(log, 0o640)
    audit.log("test")
    assert d.stat().st_mode & 0o777 == 0o700 and log.stat().st_mode & 0o777 == 0o600


def test_running_ui_found_only_with_live_own_listener(tmp_path, monkeypatch):
    import threading

    from resource_advisor import config, server

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    state = server.State(config.Config(llm_enabled=False), snapshot_fn=lambda sample_s, with_disk: snap([]))
    ports: list[int] = []
    ready = threading.Event()
    threading.Thread(target=server.serve, args=(state,), daemon=True,
                     kwargs={"on_ready": lambda p: (ports.append(p), ready.set())}).start()
    ready.wait(5)
    server.write_ui_state(ports[0], state.token)
    assert cli._running_ui() == server.ui_url(ports[0], state.token)
    server.write_ui_state(ports[0], "wrong-key")
    assert cli._running_ui() == ""


def test_peer_from_other_loopback_address_is_refused():
    from resource_advisor import server

    # 127.0.0.2 could reuse the port number of our own browser connection: never looked up, always refused
    assert server._peer_is_me("127.0.0.2", 50000, 8000) is False


def test_database_inside_java_is_protected():
    from resource_advisor import collect

    es = ["java", "-Xms1g", "org.elasticsearch.bootstrap.Elasticsearch"]
    assert collect.jvm_engine("java", es) == "elasticsearch"
    assert collect.jvm_engine("java", ["java", "-jar", "my-tool.jar"]) == ""
    assert collect.jvm_engine("python3", ["python3", "kafka_client.py"]) == ""
    p = dataclasses.replace(proc("java", rss=2000, age_h=30), engine="elasticsearch")
    assert rules.evaluate(snap([p]))[0].verdict == PROTECTED


def test_wrapper_whose_child_writes_is_not_suggested():
    parent = proc("backup-job", pid=7000, rss=900, age_h=30)
    child = proc("restic", pid=7001, ppid=7000, rss=60, age_h=30)
    cands = rules.evaluate(snap([parent, child]))
    assert all(c.verdict != SUGGEST_STOP for c in cands)
