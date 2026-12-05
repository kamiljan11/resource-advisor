from __future__ import annotations

import json
import subprocess

from resource_advisor import llm, rules
from resource_advisor.model import PROTECTED, REVIEW, SUGGEST_STOP

from .conftest import golden


def cands():
    return rules.evaluate(golden())


def ids(cs, verdict):
    return [c.id for c in cs if c.verdict == verdict]


def test_model_cannot_unprotect_or_widen():
    cs = cands()
    prot, review, sug = ids(cs, PROTECTED)[0], ids(cs, REVIEW)[0], ids(cs, SUGGEST_STOP)[0]
    raw = {"advice": [
        {"id": prot, "verdict": "suggest_stop", "note": "kill it"},
        {"id": review, "verdict": "suggest_stop", "note": "kill it too"},
        {"id": "p:1:1", "verdict": "suggest_stop", "note": "invented id"},
        {"id": sug, "verdict": "keep", "note": "user may need it"},
        {"id": sug, "verdict": "nuke", "note": "unknown verdict"},
    ]}
    adv = llm.validate_advice(raw, cs)
    assert prot not in adv and "p:1:1" not in adv
    assert adv[review]["verdict"] == REVIEW  # clamped back, not widened
    llm.apply_advice(cs, adv)
    by = {c.id: c for c in cs}
    assert by[prot].verdict == PROTECTED
    assert by[review].verdict == REVIEW
    assert by[sug].verdict == "keep" and "caution" in by[sug].reason


def test_garbage_output_gives_no_advice():
    cs = cands()
    for raw in [None, [], "text", {"advice": "x"}, {"advice": [1, None, {"id": 3}]}]:
        assert llm.validate_advice(raw, cs) == {}


def test_prompt_has_no_protected_items_and_no_home_paths():
    cs = cands()
    items = llm.build_items(cs)
    assert all(i["rules_verdict"] != PROTECTED for i in items)
    assert "/home/" not in json.dumps(items)


def test_second_opinion_with_fake_runner_and_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    cs = cands()
    sug = ids(cs, SUGGEST_STOP)[0]
    answer = "Sure: " + json.dumps({"advice": [{"id": sug, "verdict": "review", "note": "in use?"}]})
    ok = llm.second_opinion(cs, runner=lambda prompt, model: answer)
    assert ok["advice"][sug]["verdict"] == REVIEW

    def boom(prompt, model):
        raise RuntimeError("down")
    bad = llm.second_opinion(cs, runner=boom)
    assert bad["advice"] == {} and "Rules still apply" in bad["error"]
    log = (tmp_path / "resource-advisor" / "audit.jsonl").read_text()
    assert '"ok": true' in log and '"ok": false' in log


def test_cli_runs_on_subscription_without_api_key_and_without_tools(monkeypatch):
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["env"] = argv, kw["env"]
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"result": '{"advice":[]}'}), stderr="")

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-not-real")
    monkeypatch.setattr(llm.subprocess, "run", fake_run)
    out = llm._run_claude("hi", "claude-fable-5-2")
    assert out == '{"advice":[]}'
    assert "ANTHROPIC_API_KEY" not in seen["env"]
    argv = seen["argv"]
    assert argv[:2] == ["claude", "-p"] and "--bare" not in argv  # --bare would require an API key
    assert argv[argv.index("--model") + 1] == "claude-fable-5-2"
    assert argv[argv.index("--tools") + 1] == ""  # the model gets no tools at all
    assert llm.DEFAULT_MODEL == "claude-fable-5-2"
