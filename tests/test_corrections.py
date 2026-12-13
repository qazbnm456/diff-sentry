"""Correction provenance: what rejected or changed the planner's output is recorded where a trainer reads it.

A refused SUBMIT (an `inconclusive` on a change with content, an accusation that quotes nothing, a payload that fails `ChangeVerdict`) is a `validation_feedback` correction of the planner call that made it, so `export_sft_turns(render="adapter")` puts it in that record's `provenance.turn`. The response's override of a finalized verdict (`normalize.outcome_override`) is a `content_change` at artifact scope. Both sit inside correction checks, and recording never fails a run.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest
from pydantic import ValidationError
from rlm_harness import RLMTask, TraceRecorder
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

def test_a_refused_inconclusive_is_the_refused_calls_correction(tmp_path):
    verdict, events = _run_scripted(
        tmp_path, MALICIOUS_EVENT, hand_over=True,
        steps=[submit({"verdict": _INCONCLUSIVE}), submit({"verdict": MALICIOUS_VERDICT})],
        planner_turns=[{"reasoning": "unsure", "code": "SUBMIT(...)"}, {"reasoning": "decide", "code": "SUBMIT(...)"}])
    assert verdict.verdict == "malicious"
    assert any(e["type"] == "run_start" and e["payload"].get("provenance") == 1 for e in events)
    [c] = _corrections(events)
    assert (c["actor"], c["kind"], c["reason"], c["applied"]) == (
        "validator", "validation_feedback", "inconclusive_refused", False)
    assert c["scope"] == "turn" and c["call_key"] == "action:0" and c["detail"] == {"refusals_left": 1}
    turns = _turns(events)
    assert _reasons(turns["action:0"]["provenance"]["turn"]) == ["inconclusive_refused"]
    assert turns["action:1"]["provenance"]["turn"] == []
    assert [k["completed"] for k in _checks(events, "validator")] == [False, True]
    assert _checks(events, "validator")[-1]["detail"] == {"covers": "submit"}


def test_an_unquoted_accusation_is_recorded_on_its_call(tmp_path):
    verdict, events = _run_scripted(
        tmp_path, MALICIOUS_EVENT, hand_over=True,
        steps=[submit({"verdict": _UNQUOTED}), submit({"verdict": MALICIOUS_VERDICT})],
        planner_turns=[{"reasoning": "accuse", "code": "SUBMIT(...)"}, {"reasoning": "quote", "code": "SUBMIT(...)"}])
    assert verdict.verdict == "malicious"
    turns = _turns(events)
    assert _reasons(turns["action:0"]["provenance"]["turn"]) == ["unquoted_accusation"]
    assert turns["action:0"]["provenance"]["turn"][0]["detail"] == {"refusals_left": 0}


def test_a_payload_that_fails_the_schema_is_recorded_with_its_field_names(tmp_path):
    verdict, events = _run_scripted(
        tmp_path, MALICIOUS_EVENT, hand_over=True,
        steps=[submit({"verdict": {**MALICIOUS_VERDICT, "confidence": 1.5}}), submit({"verdict": MALICIOUS_VERDICT})],
        planner_turns=[{"reasoning": "a", "code": "SUBMIT(...)"}, {"reasoning": "b", "code": "SUBMIT(...)"}])
    assert verdict.verdict == "malicious"
    [c] = _turns(events)["action:0"]["provenance"]["turn"]
    assert c["reason"] == "submit_schema_invalid" and c["detail"] == {"fields": ["confidence"]}


def test_a_refusal_and_a_schema_error_in_one_submit_record_both(tmp_path):
    _verdict, events = _run_scripted(
        tmp_path, MALICIOUS_EVENT, hand_over=True,
        steps=[submit({"verdict": {**_INCONCLUSIVE, "confidence": 2}}), submit({"verdict": MALICIOUS_VERDICT})],
        planner_turns=[{"reasoning": "a", "code": "SUBMIT(...)"}, {"reasoning": "b", "code": "SUBMIT(...)"}])
    assert sorted(_reasons(_turns(events)["action:0"]["provenance"]["turn"])) == [
        "inconclusive_refused", "submit_schema_invalid"]


def test_a_change_with_nothing_to_read_still_records_a_schema_error(tmp_path):
    verdict, events = _run_scripted(
        tmp_path, _EMPTY_PUSH, hand_over=True,
        steps=[submit({"verdict": {**_INCONCLUSIVE, "confidence": 1.5}}), submit({"verdict": _INCONCLUSIVE})],
        planner_turns=[{"reasoning": "a", "code": "SUBMIT(...)"}, {"reasoning": "b", "code": "SUBMIT(...)"}])
    assert verdict.verdict == "inconclusive"
    assert _reasons(_turns(events)["action:0"]["provenance"]["turn"]) == ["submit_schema_invalid"]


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

def test_a_run_that_raises_leaves_the_validator_check_open(tmp_path, monkeypatch):
    async def boom(self, **inputs):
        raise RuntimeError("endpoint down")

    monkeypatch.setattr(RLMTask, "arun", boom)
    with pytest.raises(RuntimeError):
        _run_scripted(tmp_path, MALICIOUS_EVENT, hand_over=True, steps=[], planner_turns=[])
    events = load_events(str(tmp_path / "pr-7.jsonl"), "pr-7")
    assert [k["completed"] for k in _checks(events, "validator")] == [False]
    assert _checks(events, "application") == []


def test_a_failing_writer_changes_nothing_the_planner_sees(tmp_path, monkeypatch):
    from diff_sentry import detect

    def broken(**kw):
        raise OSError("disk full")

    monkeypatch.setattr(schema, "record_correction", broken)
    monkeypatch.setattr(detect, "record_correction", broken)
    monkeypatch.setattr(detect, "record_correction_check", broken)
    verdict, events = _run_scripted(
        tmp_path, _EMPTY_PUSH, hand_over=True,
        steps=[submit({"verdict": {**_BENIGN, "confidence": 1.5}}), submit({"verdict": _BENIGN})],
        planner_turns=[{"reasoning": "a", "code": "SUBMIT(...)"}, {"reasoning": "b", "code": "SUBMIT(...)"}])
    assert verdict.verdict == "benign"
    assert "confidence" in next(e["payload"].get("output", "") for e in events if e["type"] == "main_step")
    assert not [e for e in events if e["type"] in ("correction", "correction_check")]


def test_a_failing_writer_leaves_the_refusal_text_unchanged(tmp_path, monkeypatch):
    def broken(**kw):
        raise OSError("disk full")

    _verdict, plain = _run_scripted(
        tmp_path / "a", MALICIOUS_EVENT, hand_over=True,
        steps=[submit({"verdict": _INCONCLUSIVE}), submit({"verdict": MALICIOUS_VERDICT})],
        planner_turns=[{"reasoning": "a", "code": "SUBMIT(...)"}, {"reasoning": "b", "code": "SUBMIT(...)"}])
    monkeypatch.setattr(schema, "record_correction", broken)
    verdict, events = _run_scripted(
        tmp_path / "b", MALICIOUS_EVENT, hand_over=True,
        steps=[submit({"verdict": _INCONCLUSIVE}), submit({"verdict": MALICIOUS_VERDICT})],
        planner_turns=[{"reasoning": "a", "code": "SUBMIT(...)"}, {"reasoning": "b", "code": "SUBMIT(...)"}])
    assert verdict.verdict == "malicious"
    outputs = [[e["payload"].get("output") for e in evs if e["type"] == "main_step"] for evs in (plain, events)]
    assert "refused" in outputs[0][0] and outputs[0] == outputs[1]
    assert _corrections(events) == []


def test_validation_outside_a_run_writes_nothing_and_still_refuses(tmp_path):
    model = schema.decisive_verdict_model("1 file")
    with pytest.raises(ValidationError, match="refused"):
        model.model_validate(_INCONCLUSIVE)                     # no recorder: nothing to write to
    path = str(tmp_path / "t.jsonl")
    with TraceRecorder(path, run_id="r"), pytest.raises(ValidationError):
        model.model_validate(_INCONCLUSIVE)                     # a recorder, but no planner call: run scope
    [c] = _corrections(load_events(path, "r"))
    assert c["reason"] == "inconclusive_refused" and c["scope"] == "run"
    with TraceRecorder(path, run_id="r2"), schema.no_refusal(), pytest.raises(ValidationError):
        model.model_validate({**_INCONCLUSIVE, "confidence": 3})
    assert _corrections(load_events(path, "r2")) == []


def test_a_field_name_is_the_only_text_a_schema_error_records(tmp_path):
    path = str(tmp_path / "t.jsonl")
    with TraceRecorder(path, run_id="r"), pytest.raises(ValidationError):
        schema.decisive_verdict_model(None).model_validate({"verdict": "benign", "confidence": "x"})
    [c] = _corrections(load_events(path, "r"))
    assert c["detail"] == {"fields": ["confidence", "rationale", "summary"]}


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

