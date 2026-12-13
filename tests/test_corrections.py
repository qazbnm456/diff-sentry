"""Correction provenance: what rejected or changed the planner's output is recorded where a trainer reads it.

Every SUBMIT dspy rejects is a `validation_feedback` correction of the planner call that made it, recorded by rlm-harness: diff-sentry's refusals (an `inconclusive` on a change with content, an accusation that quotes nothing) are `SubmitRefusal`s under diff-sentry's codes, and any other rejection is under the kit's `submit_*` codes. `export_sft_turns(render="adapter")` puts it in that record's `provenance.turn`. The response's override of a finalized verdict (`normalize.outcome_override`) is a `content_change` at artifact scope. Both sit inside correction checks, and recording never fails a run.
"""
from __future__ import annotations

import json
import subprocess
import sys

import pytest
import rlm_harness.task as kit_task
from dspy.primitives.code_interpreter import FinalOutput
from rlm_harness import RLMTaskError, TraceRecorder
from rlm_harness.dataset import export_sft_turns
from rlm_harness.testing import call, submit
from rlm_harness.trace import load_events

from diff_sentry import schema
from diff_sentry.assemble import verdict_from_events
from diff_sentry.normalize import normalize_event, outcome_override, raw_content
from diff_sentry.response import build_response
from diff_sentry.rl_export import export_dataset
from tests.conftest import MALICIOUS_EVENT, MALICIOUS_VERDICT
from tests.test_forward_offline import _INCONCLUSIVE, _run_scripted

_EMPTY_PUSH = {"repo": "acme/app", "kind": "push", "number": 0}
_UNQUOTED = {**MALICIOUS_VERDICT, "rationale": "it downloads and runs a payload"}
_BENIGN = {**_INCONCLUSIVE, "verdict": "benign"}


def _corrections(events, **match):
    return [e["payload"] for e in events if e["type"] == "correction"
            and all(e["payload"].get(k) == v for k, v in match.items())]


def _checks(events, actor):
    return [e["payload"] for e in events if e["type"] == "correction_check" and e["payload"]["actor"] == actor]


def _turns(events, run_id="pr-7"):
    return {r["call_key"]: r for r in export_sft_turns({run_id: events}, render="adapter")}


def _reasons(entries):
    return [c["reason"] for c in entries]


# ── turn scope: a refused SUBMIT is a correction of the call that made it ─────────────────────────

def _submits(tmp_path, event, *verdicts, steps=None):
    """A run whose planner SUBMITs each of `verdicts` in turn (or runs `steps`), one planner call per SUBMIT."""
    steps = steps if steps is not None else [submit({"verdict": v}) for v in verdicts]
    return _run_scripted(tmp_path, event, hand_over=True, steps=steps,
                         planner_turns=[{"reasoning": f"t{i}", "code": "SUBMIT(...)"} for i in range(len(steps))])


def _refusal(reason, call_key, left):
    return {"actor": "validator", "kind": "validation_feedback", "reason": reason, "applied": False,
            "scope": "turn", "call_key": call_key, "detail": {"field": "verdict", "refusal": {"refusals_left": left}}}


def _shape(c):
    return {k: c.get(k) for k in ("actor", "kind", "reason", "applied", "scope", "call_key", "detail")}


def test_a_refused_inconclusive_is_the_refused_calls_correction(tmp_path):
    verdict, events = _submits(tmp_path, MALICIOUS_EVENT, _INCONCLUSIVE, MALICIOUS_VERDICT)
    assert verdict.verdict == "malicious"
    assert any(e["type"] == "run_start" and e["payload"].get("provenance") == 1 for e in events)
    assert [_shape(c) for c in _corrections(events)] == [_refusal("inconclusive_refused", "action:0", 1)]
    turns = _turns(events)
    assert _reasons(turns["action:0"]["provenance"]["turn"]) == ["inconclusive_refused"]
    assert turns["action:1"]["provenance"]["turn"] == []
    assert [(k["completed"], k["scope"], k["detail"]) for k in _checks(events, "validator")] == [
        (False, "attempt", {"checker": "submit"}), (True, "attempt", {"checker": "submit"})]


def test_two_inconclusive_refusals_then_the_third_stands_each_recorded_once(tmp_path):
    verdict, events = _submits(tmp_path, MALICIOUS_EVENT, _INCONCLUSIVE, _INCONCLUSIVE, _INCONCLUSIVE)
    assert verdict.verdict == "inconclusive"
    assert [_shape(c) for c in _corrections(events)] == [
        _refusal("inconclusive_refused", "action:0", 1), _refusal("inconclusive_refused", "action:1", 0)]


def test_an_unquoted_accusation_is_refused_once_and_recorded_once(tmp_path):
    verdict, events = _submits(tmp_path, MALICIOUS_EVENT, _UNQUOTED, _UNQUOTED)
    assert verdict.verdict == "malicious"
    assert [_shape(c) for c in _corrections(events)] == [_refusal("unquoted_accusation", "action:0", 0)]
    assert _reasons(_turns(events)["action:0"]["provenance"]["turn"]) == ["unquoted_accusation"]


def test_a_payload_that_fails_the_schema_is_the_kits_type_error(tmp_path):
    verdict, events = _submits(tmp_path, MALICIOUS_EVENT, {**MALICIOUS_VERDICT, "confidence": 1.5}, MALICIOUS_VERDICT)
    assert verdict.verdict == "malicious"
    [c] = _turns(events)["action:0"]["provenance"]["turn"]
    assert c["reason"] == "submit_type_error" and c["detail"] == {"fields": ["verdict"]}


def test_a_submit_missing_the_verdict_and_one_that_is_not_a_dict_are_recorded(tmp_path):
    _v, events = _submits(tmp_path / "a", MALICIOUS_EVENT, steps=[submit({}), submit({"verdict": MALICIOUS_VERDICT})])
    assert [(c["reason"], c["call_key"], c.get("detail")) for c in _corrections(events)] == [
        ("submit_missing_fields", "action:0", {"fields": ["verdict"]})]
    _v, events = _submits(tmp_path / "b", MALICIOUS_EVENT,
                          steps=[lambda _t, _v: FinalOutput("x"), submit({"verdict": MALICIOUS_VERDICT})])
    assert [(c["reason"], c["call_key"]) for c in _corrections(events)] == [("submit_not_dict", "action:0")]


def test_a_refusal_and_a_schema_error_in_one_submit_record_both(tmp_path):
    _verdict, events = _submits(tmp_path, MALICIOUS_EVENT, {**_INCONCLUSIVE, "confidence": 2}, MALICIOUS_VERDICT)
    assert sorted(_reasons(_turns(events)["action:0"]["provenance"]["turn"])) == [
        "inconclusive_refused", "submit_type_error"]


def test_a_change_with_nothing_to_read_still_records_a_schema_error(tmp_path):
    verdict, events = _submits(tmp_path, _EMPTY_PUSH, {**_INCONCLUSIVE, "confidence": 1.5}, _INCONCLUSIVE)
    assert verdict.verdict == "inconclusive"
    assert _reasons(_turns(events)["action:0"]["provenance"]["turn"]) == ["submit_type_error"]


def test_the_run_model_has_the_base_schema():
    assert schema.decisive_verdict_model(None).model_json_schema() == schema.ChangeVerdict.model_json_schema()
    model = schema.decisive_verdict_model("2 files", quotable=("x", frozenset()))
    assert model.model_json_schema() == schema.ChangeVerdict.model_json_schema()


def test_the_iteration_cap_extract_records_no_correction(tmp_path):
    verdict, events = _run_scripted(
        tmp_path, MALICIOUS_EVENT, hand_over=True, max_iterations=1,
        steps=[call("scan_indicators", region=raw_content(MALICIOUS_EVENT))],
        planner_turns=[{"reasoning": "scan", "code": "scan_indicators(event)"},
                       {"reasoning": "out of turns", "verdict": json.dumps(_INCONCLUSIVE)}])
    assert verdict.verdict == "inconclusive"
    assert _corrections(events) == []
    assert [k["completed"] for k in _checks(events, "validator")] == [False, True]


def test_a_valid_submit_records_nothing_but_the_checks(tmp_path):
    _verdict, events = _run_scripted(
        tmp_path, MALICIOUS_EVENT, hand_over=True,
        steps=[submit({"verdict": MALICIOUS_VERDICT})], planner_turns=[{"reasoning": "b", "code": "SUBMIT(...)"}])
    assert _corrections(events) == []
    assert [k["completed"] for k in _checks(events, "application")] == [False, True]
    assert all(k["scope"] == "artifact" and k["artifact"] == "response.status" for k in _checks(events, "application"))


# ── artifact scope: the response's override of the verdict ────────────────────────────────────────

@pytest.mark.parametrize(("event", "submitted", "reason"), [
    (_EMPTY_PUSH, _BENIGN, "ungroundable_downgrade"),
    (_EMPTY_PUSH, _INCONCLUSIVE, None),
    (_EMPTY_PUSH, {**_INCONCLUSIVE, "verdict": ""}, "empty_verdict"),
    (MALICIOUS_EVENT, {**_INCONCLUSIVE, "verdict": ""}, "empty_verdict"),
    (MALICIOUS_EVENT, MALICIOUS_VERDICT, None),
])
def test_the_response_override_is_recorded_as_the_response_applies_it(tmp_path, event, submitted, reason):
    _verdict, events = _run_scripted(
        tmp_path, event, hand_over=True,
        steps=[submit({"verdict": submitted})], planner_turns=[{"reasoning": "b", "code": "SUBMIT(...)"}])
    recorded = _corrections(events, actor="application")
    assert _reasons(recorded) == ([reason] if reason else [])
    for c in recorded:
        assert (c["kind"], c["applied"], c["scope"], c["artifact"]) == (
            "content_change", True, "artifact", "response.status")
    response = build_response(verdict_from_events(events), events, "pr-7")
    assert (response.status == "inconclusive") == (reason is not None or submitted["verdict"] == "inconclusive")
    if reason:
        assert _reasons(_turns(events)["action:0"]["provenance"]["artifact"]) == [reason]
        assert _turns(events)["action:0"]["provenance"]["turn"] == []


def test_outcome_override_follows_the_response_order():
    empty = normalize_event(_EMPTY_PUSH)
    assert outcome_override("", empty) == "empty_verdict"
    assert outcome_override(None, None) == "empty_verdict"
    assert outcome_override("Inconclusive", empty) is None
    assert outcome_override("benign", empty) == "ungroundable_downgrade"
    assert outcome_override("benign", None) is None
    assert outcome_override("malicious", normalize_event(MALICIOUS_EVENT)) is None


# ── recording never fails a run ───────────────────────────────────────────────────────────────────

def test_a_run_that_raises_leaves_the_validator_check_open(tmp_path):
    def boom(_tools, _variables):
        raise RuntimeError("sandbox died")

    with pytest.raises(RLMTaskError):
        _submits(tmp_path, MALICIOUS_EVENT, steps=[boom])
    events = load_events(str(tmp_path / "pr-7.jsonl"), "pr-7")
    assert [(k["completed"], k["scope"]) for k in _checks(events, "validator")] == [(False, "attempt")]
    assert _checks(events, "application") == []


def _break_the_writers(monkeypatch):
    from diff_sentry import detect

    def broken(**kw):
        raise OSError("disk full")

    for module in (kit_task, detect):
        monkeypatch.setattr(module, "record_correction", broken)
        monkeypatch.setattr(module, "record_correction_check", broken)


def test_a_failing_writer_changes_nothing_the_planner_sees(tmp_path, monkeypatch):
    _break_the_writers(monkeypatch)
    verdict, events = _submits(tmp_path, _EMPTY_PUSH, {**_BENIGN, "confidence": 1.5}, _BENIGN)
    assert verdict.verdict == "benign"
    assert "confidence" in next(e["payload"].get("output", "") for e in events if e["type"] == "main_step")
    assert not [e for e in events if e["type"] in ("correction", "correction_check")]


def test_a_failing_writer_leaves_the_refusal_text_unchanged(tmp_path, monkeypatch):
    _verdict, plain = _submits(tmp_path / "a", MALICIOUS_EVENT, _INCONCLUSIVE, MALICIOUS_VERDICT)
    _break_the_writers(monkeypatch)
    verdict, events = _submits(tmp_path / "b", MALICIOUS_EVENT, _INCONCLUSIVE, MALICIOUS_VERDICT)
    assert verdict.verdict == "malicious"
    outputs = [[e["payload"].get("output") for e in evs if e["type"] == "main_step"] for evs in (plain, events)]
    assert "refused" in outputs[0][0] and outputs[0] == outputs[1]
    assert _corrections(events) == []


def test_the_planner_reads_the_same_with_and_without_a_recorder(tmp_path, monkeypatch):
    """What the planner is sent, every request of a run that is refused in each way, is the same whether or not a recorder is active."""
    import asyncio

    import dspy.clients.engines.dummy_engine as dummy
    from rlm_harness import RLMConfig, configure
    from rlm_harness.testing import ScriptedInterpreter, scripted_lm

    from diff_sentry.config import DetectConfig
    from diff_sentry.detect import ClassifyChange

    sent: list = []
    complete = dummy.DummyEngine._complete_messages
    monkeypatch.setattr(dummy.DummyEngine, "_complete_messages", lambda self, m: (sent.append(m), complete(self, m))[1])
    # Refused (one left), refused unquoted, refused with a schema error too (none left), then it stands.
    script = [_INCONCLUSIVE, _UNQUOTED, {**_INCONCLUSIVE, "confidence": 2}, _INCONCLUSIVE]

    def run(record):
        sent.clear()
        configure(RLMConfig(main_model="x", sub_model="x", interpreter="mock", observe=False, max_iterations=10),
                  main_lm=scripted_lm([{"reasoning": f"t{i}", "code": "SUBMIT(...)"} for i in range(len(script))]),
                  sub_lm=scripted_lm([{"reasoning": "r", "verdict": "{}"}]))
        cfg = DetectConfig(main_model="x", sub_model="x", interpreter="mock", classifier_model="x",
                           siem_webhook_url="https://siem.example/hook")
        task = ClassifyChange(config=cfg, interpreter=ScriptedInterpreter([submit({"verdict": v}) for v in script]),
                              event=MALICIOUS_EVENT)

        async def go():
            if not record:
                return await task.arun(event=normalize_event(MALICIOUS_EVENT))
            with TraceRecorder(str(tmp_path / "r.jsonl"), run_id="r", meta={}):
                return await task.arun(event=normalize_event(MALICIOUS_EVENT))

        return asyncio.run(go()).verdict, list(sent)

    recorded, plain = run(True), run(False)
    assert recorded == plain and recorded[0] == "inconclusive" and len(recorded[1]) == len(script)
    assert "refused" in str(recorded[1][1])
    assert _corrections(load_events(str(tmp_path / "r.jsonl"), "r"))


# ── read side ─────────────────────────────────────────────────────────────────────────────────────

def test_the_export_bundle_carries_each_runs_corrections(tmp_path):
    _verdict, events = _run_scripted(
        tmp_path, MALICIOUS_EVENT, hand_over=True,
        steps=[submit({"verdict": _INCONCLUSIVE}), submit({"verdict": MALICIOUS_VERDICT})],
        planner_turns=[{"reasoning": "a", "code": "SUBMIT(...)"}, {"reasoning": "b", "code": "SUBMIT(...)"}])
    bundle = export_dataset({"pr-7": events})["corrections"]["pr-7"]
    assert bundle["known"] is True
    assert _reasons(c for c in bundle["corrections"] if c["source"] == "recorded") == ["inconclusive_refused"]


def test_the_modules_that_record_stay_dspy_free():
    code = "import sys, diff_sentry.schema, diff_sentry.rl_export, diff_sentry.response; sys.exit('dspy' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0

