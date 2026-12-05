from __future__ import annotations

import itertools

import pytest

from resource_advisor import protect, rules
from resource_advisor.model import KEEP, PROTECTED, REVIEW, SUGGEST_STOP

from .conftest import ME, container, golden, proc, snap


def verdicts(s) -> dict[str, str]:
    return {c.label: c.verdict for c in rules.evaluate(s)}


def by_label(s, label):
    return next(c for c in rules.evaluate(s) if c.label == label)


def test_golden_verdicts(golden_snapshot):
    v = verdicts(golden_snapshot)
    assert v["python -m speech_server"] == SUGGEST_STOP  # big, idle, old, background
    assert v["browser"] == REVIEW  # an app the user opened is never auto-suggested
    assert v["qemu-system-x86"] == PROTECTED  # systemd service
    assert v["node automation"] == PROTECTED  # systemd service (workflow engine)
    assert v["model-runner"] == PROTECTED  # another user
    assert v["soffice.bin"] == PROTECTED  # unsaved work
    assert v["keepassxc"] == PROTECTED
    assert v["steam"] == PROTECTED
    assert v["python train.py"] == PROTECTED  # younger than 10 min
    assert v["dockerd"] == PROTECTED  # root
    assert v["claude"] == PROTECTED and v["node server.js"] == PROTECTED  # AI session and its tools
    assert v["old-project"] == SUGGEST_STOP
    assert v["secrets-vault"] == PROTECTED
    assert v["fresh-stack"] == PROTECTED
    assert v["tiny-stack"] == KEEP
    assert "helper" not in v or v["helper"] == KEEP


def test_reason_is_always_given(golden_snapshot):
    for c in rules.evaluate(golden_snapshot):
        assert c.reason and len(c.reason) > 15, c


def test_browser_renderers_grouped_with_parent(golden_snapshot):
    b = by_label(golden_snapshot, "browser")
    assert len(b.members) == 9 and b.rss_mb == 900 + 8 * 250


@pytest.mark.parametrize("name", sorted(protect.SYSTEM_NAMES | protect.SECRET_NAMES | protect.UNSAVED_WORK_NAMES
                                        | protect.AGENT_SESSION_NAMES | protect.GAMING_NAMES))
def test_every_listed_name_is_protected_even_when_huge_and_idle(name):
    p = proc(name, rss=50000, cpu=0, age_h=100)
    assert by_label(snap([p]), p.cmd).verdict == PROTECTED


@pytest.mark.parametrize("prefix", protect.SYSTEM_PREFIXES)
def test_system_prefixes(prefix):
    p = proc(prefix + "thing", rss=5000, age_h=50)
    assert by_label(snap([p]), p.cmd).verdict == PROTECTED


def test_root_other_user_self_ancestor_kernel():
    cases = [proc("srv-a", uid=0), proc("srv-b", uid=ME + 1), proc("srv-c", pid=4242), proc("srv-d", pid=4343),
             proc("srv-e", ppid=2)]
    s = snap(cases, my_pid=4242, ancestors=frozenset({4343}))
    for c in rules.evaluate(s):
        assert c.verdict == PROTECTED, c


def test_protected_child_protects_the_parent_app():
    parent = proc("launcher-x", pid=7000, rss=900, age_h=10)
    child = proc("vim", pid=7001, ppid=7000, rss=20, age_h=10)
    c = by_label(snap([parent, child]), "launcher-x")
    assert c.verdict == PROTECTED and "would also end" in c.reason


def test_young_app_judged_by_oldest_member():
    old = proc("worker", pid=7100, rss=900, age_h=10)
    young_child = proc("worker", ppid=7100, rss=100, age_h=0.01)
    assert by_label(snap([old, young_child]), "worker").verdict == SUGGEST_STOP


def test_extra_protected_names_and_container_patterns():
    s = snap([proc("my-sync", rss=900, age_h=10)], [container("db", "client-x", mem=900)])
    v = {c.label: c.verdict for c in rules.evaluate(s, extra_names=["my-sync"], extra_container_patterns=["client-*"])}
    assert v == {"my-sync": PROTECTED, "client-x": PROTECTED}


def test_busy_is_review_not_suggest():
    assert by_label(snap([proc("encoder", rss=2000, cpu=300, age_h=5)]), "encoder").verdict == REVIEW


def test_grid_property_protected_names_never_offered():
    names = sorted(protect.SYSTEM_NAMES | protect.SECRET_NAMES | protect.AGENT_SESSION_NAMES)
    grid = itertools.product(names, [0, 400, 1e5], [0.0, 1.0, 90.0], [0.01, 3, 500], [False, True])
    for name, rss, cpu, age_h, desk in grid:
        p = proc(name, rss=rss, cpu=cpu, age_h=age_h, desktop_app=desk)
        for c in rules.evaluate(snap([p])):
            assert c.verdict == PROTECTED


def test_container_secret_patterns():
    for name in ["vault", "team-infisical-backend", "vaultwarden", "keycloak-db", "my-secrets"]:
        assert protect.container_protection(container(name)) != ""
    assert protect.container_protection(container("web", "shop")) == ""


def test_scrub_home_paths():
    assert protect.scrub("/home/alice/src/x and /Users/bob/y") == "~/src/x and ~/y"


def test_memory_context():
    assert "no memory pressure" in rules.memory_context({"ram_total_mb": 100, "ram_available_mb": 70})
    assert "will help" in rules.memory_context({"ram_total_mb": 100, "ram_available_mb": 10})


def test_golden_has_no_unexpected_suggestions():
    sug = {c.label for c in rules.evaluate(golden()) if c.verdict == SUGGEST_STOP}
    assert sug == {"python -m speech_server", "old-project"}
