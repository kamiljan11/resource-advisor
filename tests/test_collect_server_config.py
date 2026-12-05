from __future__ import annotations

import http.client
import json
import threading

import pytest

from resource_advisor import collect, config, server

from .conftest import golden


# ---------- collector parsers ----------
def test_parse_stat_comm_with_spaces_and_parens():
    rest = " ".join(["S", "42", "1", "1", "34816"] + ["0"] * 6 + ["100", "50"] + ["0"] * 6 + ["777", "0", "250"])
    st = collect.parse_stat(f"123 (we(ird) name) {rest}")
    assert st == ("we(ird) name", 42, 34816, 150, 777, 250)
    assert collect.parse_stat("") is None and collect.parse_stat("garbage") is None


@pytest.mark.parametrize(("argv", "expected"), [
    (["/usr/bin/python3", "-m", "http.server", "--token", "abc"], "python3 -m http.server"),
    (["node", "--inspect", "/opt/app/server.js", "SECRET=xyz"], "node server.js"),
    (["/usr/bin/foo", "--password", "hunter2"], "foo"),
    (["/opt/browser/browser --type=renderer --lang=en"], "browser"),
    (["python3", "opaque-argument-without-extension"], "python3"),
    ([], ""),
])
def test_safe_cmd_never_leaks_arguments(argv, expected):
    assert collect.safe_cmd(argv) == expected


def test_fdinfo_gpu_dedupes_clients():
    a = "drm-client-id:\t7\ndrm-memory-vram:\t2048 KiB\n"
    b = "drm-client-id:\t7\ndrm-memory-vram:\t2048 KiB\n"
    c = "drm-client-id:\t8\ndrm-total-local:\t1 MiB\n"
    assert collect.parse_fdinfo_gpu([a, b, c]) == 3.0


def test_parse_nvidia():
    assert collect.parse_nvidia("123, 500\n123, 100\nbad\n7, x") == {123: 600.0}


def test_mem_units():
    assert collect.mem_mb("512MiB / 31GiB") == 512.0
    assert collect.mem_mb("1.5GiB / 31GiB") == 1536.0
    assert collect.mem_mb("nonsense") == 0.0


def test_parse_docker_join():
    ps = "aaaaaaaaaaaa\tweb-db\tshop\tpostgres:16\nbbbbbbbbbbbb\tlone\t\tredis:7\n"
    stats = "aaaaaaaaaaaa\t200MiB / 30GiB\t1.5%\nbbbbbbbbbbbb\t20MiB / 30GiB\t0.00%\n"
    started = "aaaaaaaaaaaafull\t2026-01-01T00:00:00.123456789Z\tfalse\nbbbbbbbbbbbbfull\tbroken\ttrue\n"
    now = 1767225600.0 + 7200  # 2026-01-01T02:00Z
    cs = collect.parse_docker(ps, stats, started, now)
    assert [(c.name, c.project, c.mem_mb, c.cpu_pct) for c in cs] == [("web-db", "shop", 200.0, 1.5),
                                                                       ("lone", "", 20.0, 0.0)]
    assert cs[0].age_s == 7200 and cs[1].age_s is None
    assert cs[0].auto_remove is False and cs[1].auto_remove is True


def test_auto_remove_unknown_counts_as_true():
    ps = "aaaaaaaaaaaa\tweb\tshop\tnginx\n"
    cs = collect.parse_docker(ps, "", "aaaaaaaaaaaafull\t2026-01-01T00:00:00Z\n", 1767225600.0)
    assert cs[0].auto_remove is True


def test_tcp_owner_parser():
    table = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
             "   0: 0100007F:A000 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 1 1\n"
             "   1: 0100007F:A001 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1001        0 2 1\n")
    assert collect.parse_tcp_owner(table, 0xA000, 0x1F90) == 1000
    assert collect.parse_tcp_owner(table, 0xA001, 0x1F90) == 1001
    assert collect.parse_tcp_owner(table, 0xA002, 0x1F90) is None


def test_cgroup_classification():
    svc = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/workflow.service\n"
    app = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.example.Editor-123.scope\n"
    snapapp = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.browser.browser-x.scope\n"
    shell_child = "0::/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@wayland.service\n"
    assert collect.parse_service_unit(svc) == "workflow.service"
    assert collect.parse_service_unit(app) == "" and collect.parse_service_unit(shell_child) == ""
    assert collect.is_desktop_app(app) and collect.is_desktop_app(snapapp) and not collect.is_desktop_app(svc)


def test_ancestors():
    assert collect.ancestors_of(5, {5: 4, 4: 1, 1: 0}) == frozenset({4, 1})
    assert collect.ancestors_of(5, {5: 6, 6: 5}) == frozenset({6, 5})  # cycle-safe


# ---------- config ----------
def test_config_can_only_make_things_safer(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"min_age_minutes": 0, "protect_names": ["x"], "model": "m", "llm_enabled": False}))
    c = config.load(p)
    assert c.min_age_minutes == 10 and c.protect_names == ["x"] and c.model == "m" and c.llm_enabled is False


def test_bad_config_fails_closed(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{nope")
    c = config.load(p)
    assert c.warnings and c.broken and c.protect_names == [] and c.model == config.DEFAULT_MODEL


@pytest.mark.parametrize(("raw", "names", "broken"), [
    ({"protect_names": "sync-client"}, ["sync-client"], False),  # a lone string is understood, with a warning
    ({"protect_names": {"a": 1}}, [], True),  # anything else disables stopping
    ({"protect_names": ["ok", 3]}, [], True),
])
def test_protect_lists_never_silently_dropped(tmp_path, raw, names, broken):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(raw))
    c = config.load(p)
    assert c.protect_names == names and c.broken is broken and c.warnings


def test_unknown_config_key_fails_closed(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"protect_container": ["db"]}))  # typo of protect_containers
    c = config.load(p)
    assert c.broken and any("protect_container" in w for w in c.warnings)


def test_broken_config_refuses_every_preview(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    cfg = config.Config(llm_enabled=False, broken=True)
    state = server.State(cfg, snapshot_fn=lambda sample_s, with_disk: golden())
    ids = [c["id"] for c in state.report()["candidates"] if c["verdict"] == "suggest_stop"]
    assert ids and "disabled" in state.actions.preview(ids[:1])["error"]


# ---------- local server gates ----------
@pytest.fixture
def ui(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    state = server.State(config.Config(llm_enabled=False), snapshot_fn=lambda sample_s, with_disk: golden())
    ports: list[int] = []
    ready = threading.Event()

    def on_ready(port):
        ports.append(port)
        ready.set()
    t = threading.Thread(target=server.serve, args=(state,), kwargs={"on_ready": on_ready}, daemon=True)
    t.start()
    ready.wait(5)
    return state, ports[0]


def req(port, method, path, *, host=None, token=None, origin=None, body=None, ctype="application/json"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": host or f"127.0.0.1:{port}"}
    if token:
        h["X-Token"] = token
    if origin:
        h["Origin"] = origin
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = ctype
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    out = r.status, r.read()
    c.close()
    return out


def test_page_does_not_contain_token_and_api_requires_it(ui):
    state, port = ui
    code, page = req(port, "GET", "/")
    assert code == 200 and state.token.encode() not in page
    assert req(port, "GET", "/api/report")[0] == 403
    assert req(port, "GET", "/api/report", token=state.token[::-1])[0] == 403
    code, body = req(port, "GET", "/api/report", token=state.token)
    rep = json.loads(body)
    assert code == 200 and rep["candidates"] and all(c["reason"] for c in rep["candidates"])


def test_dns_rebinding_and_cross_origin_refused(ui):
    state, port = ui
    assert req(port, "GET", "/", host="evil.example:80")[0] == 403
    assert req(port, "POST", "/api/preview", token=state.token, origin="http://evil.example",
               body={"ids": []})[0] == 403
    assert req(port, "POST", "/api/preview", token=state.token, body={"ids": []}, ctype="text/plain")[0] == 415


def test_stop_requires_explicit_confirm_and_valid_plan(ui):
    state, port = ui
    assert req(port, "POST", "/api/stop", token=state.token, body={"plan_id": "x"})[0] == 400
    code, body = req(port, "POST", "/api/stop", token=state.token, body={"plan_id": "x", "confirm": True})
    assert code == 200 and "error" in json.loads(body)
    code, body = req(port, "POST", "/api/preview", token=state.token, body={"ids": "notalist"})
    assert code == 400


def test_demo_mode_cannot_act(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    state = server.State(config.Config(llm_enabled=False), demo=True)
    rep = state.report()
    assert any(c["verdict"] == "suggest_stop" for c in rep["candidates"])
    ids = [c["id"] for c in rep["candidates"] if c["verdict"] == "suggest_stop"]
    plan = state.actions.preview(ids)
    assert plan["plan_id"]
    res = state.actions.execute(plan["plan_id"])
    assert res["stopped"] == [] and res["force_plan_id"] == ""
    assert len(res["skipped"]) + len(res["failed"]) == len(plan["targets"])


def test_other_users_connection_refused_and_audited(ui, tmp_path):
    state, port = ui
    state.peer_check = lambda ip, client_port, server_port: False
    assert req(port, "GET", "/")[0] == 403
    assert req(port, "GET", "/api/report", token=state.token)[0] == 403
    log = (tmp_path / "resource-advisor" / "audit.jsonl").read_text()
    assert "bad host or other user" in log


def test_real_peer_check_accepts_own_connection(ui):
    state, port = ui
    assert state.peer_check is server._peer_is_me
    assert req(port, "GET", "/api/ping", token=state.token)[0] == 200


def test_negative_content_length_refused(ui):
    state, port = ui
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest("POST", "/api/preview", skip_host=True)
    for k, v in (("Host", f"127.0.0.1:{port}"), ("X-Token", state.token), ("Content-Type", "application/json"),
                 ("Content-Length", "-1")):
        c.putheader(k, v)
    c.endheaders()
    assert c.getresponse().status == 413
    c.close()


def test_only_one_model_call_at_a_time(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    state = server.State(config.Config(), snapshot_fn=lambda sample_s, with_disk: golden())
    state.llm_lock.acquire()
    try:
        assert "already" in state.advice()["error"]
    finally:
        state.llm_lock.release()


def test_ui_state_file_is_private(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    server.write_ui_state(4321, "tok")
    f = tmp_path / "resource-advisor" / "ui.json"
    assert json.loads(f.read_text()) == {"port": 4321, "token": "tok"}
    assert f.stat().st_mode & 0o777 == 0o600
    assert server.ui_url(4321, "tok") == "http://127.0.0.1:4321/#t=tok"


def test_cleared_ui_state_is_not_reused(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    server.write_ui_state(4321, "tok")
    server.clear_ui_state()
    assert json.loads((tmp_path / "resource-advisor" / "ui.json").read_text()) == {"port": 0, "token": ""}
    from resource_advisor import cli
    assert cli._running_ui() == ""
