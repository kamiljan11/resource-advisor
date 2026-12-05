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
    started = "aaaaaaaaaaaafull\t2026-01-01T00:00:00.123456789Z\nbbbbbbbbbbbbfull\tbroken\n"
    now = 1767225600.0 + 7200  # 2026-01-01T02:00Z
    cs = collect.parse_docker(ps, stats, started, now)
    assert [(c.name, c.project, c.mem_mb, c.cpu_pct) for c in cs] == [("web-db", "shop", 200.0, 1.5),
                                                                       ("lone", "", 20.0, 0.0)]
    assert cs[0].age_s == 7200 and cs[1].age_s is None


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


def test_bad_config_falls_back_with_warning(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{nope")
    c = config.load(p)
    assert c.warnings and c.protect_names == [] and c.model == config.DEFAULT_MODEL


# ---------- local server gates ----------
@pytest.fixture
def ui(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    state = server.State(config.Config(llm_enabled=False), snapshot_fn=lambda sample_s, with_disk: golden())
    urls: list[str] = []
    ready = threading.Event()

    def on_ready(url):
        urls.append(url)
        ready.set()
    t = threading.Thread(target=server.serve, args=(state,), kwargs={"on_ready": on_ready}, daemon=True)
    t.start()
    ready.wait(5)
    port = int(urls[0].rstrip("/").rsplit(":", 1)[1])
    return state, port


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


def test_page_embeds_token_and_api_requires_it(ui):
    state, port = ui
    code, page = req(port, "GET", "/")
    assert code == 200 and state.token.encode() in page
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
