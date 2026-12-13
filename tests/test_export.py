"""Reward-free dataset export over a real trace: labels read the ASSEMBLED (deterministic) facts."""

from __future__ import annotations

import pytest

from diff_sentry.rl_export import analyst_counts, export_dataset, load_runs


def test_export_is_reward_free_and_reads_assembled_labels(make_trace, tmp_path):
    path = make_trace(run_id="pr-7")
    runs = load_runs(path)
    bundle = export_dataset(runs)

    # every exported action carries reward=None (the stage boundary: scoring is a separate project)
    assert all(a.get("reward") is None for a in bundle["actions"])

    labels = bundle["labels"]["pr-7"]
    assert labels["verdict"] == "malicious"
    assert labels["signal"] is True
    assert labels["indicator_count"] >= 2
    assert labels["max_indicator_severity"] == "critical"

    # the second-stage classifier records split out as their own single-turn stream
    assert bundle["classifier"], "deep_classify call should appear in the classifier split"

    metrics = bundle["metrics"]["pr-7"]
    assert metrics["scan_calls"] >= 1
    assert metrics["deep_classify_calls"] >= 1


def test_labels_none_when_no_result(make_trace):
    runs = load_runs(make_trace(run_id="pr-9", with_result=False))
    labels = export_dataset(runs)["labels"]["pr-9"]
    assert labels["verdict"] == "none" and labels["signal"] is False
    assert labels["inconclusive"] is False


def test_inconclusive_label_is_a_reward_free_fact(make_trace):
    """The `inconclusive` OUTCOME label: True when a content-free change reached the insufficient-evidence outcome (mirrors the response backstop), False on a normal malicious run. A reward-free FACT."""
    from diff_sentry.ingest import event_from_payload

    empty = event_from_payload({})
    benign = {"summary": "s", "verdict": "benign", "confidence": 0.9, "rationale": "r", "techniques": [],
              "suspect_files": [], "indicator_ids": [], "recommended_action": "allow"}
    content_free = export_dataset(load_runs(make_trace(event=empty, verdict=benign, run_id="e1")))
    assert content_free["labels"]["e1"]["inconclusive"] is True
    normal = export_dataset(load_runs(make_trace(run_id="m1")))
    assert normal["labels"]["m1"]["inconclusive"] is False


@pytest.mark.parametrize(("content", "verdict"), [
    (True, "malicious"), (True, ""), (True, "inconclusive"),
    (False, "benign"), (False, ""), (False, "inconclusive"),
])
def test_inconclusive_label_matches_the_response(make_trace, content, verdict):
    """The label and the response read one rule (`normalize.outcome_override`): an empty verdict is inconclusive in both."""
    from diff_sentry.assemble import verdict_from_events
    from diff_sentry.ingest import event_from_payload
    from diff_sentry.response import build_response

    body = {"summary": "s", "verdict": verdict, "confidence": 0.9, "rationale": "r", "techniques": [],
            "suspect_files": [], "indicator_ids": [], "recommended_action": "allow"}
    kw = {} if content else {"event": event_from_payload({})}
    runs = load_runs(make_trace(verdict=body, run_id="r1", **kw))
    events = runs["r1"]
    response = build_response(verdict_from_events(events), events, "r1")
    assert export_dataset(runs)["labels"]["r1"]["inconclusive"] is (response.status == "inconclusive")


def test_export_carries_the_reward_free_rubric_signal(make_trace):
    """The ATLAS rubric surface rides beside the trajectory as LABELS: the fixed 4-category skeleton + deterministic per-criterion facts, never a score."""
    bundle = export_dataset(load_runs(make_trace(run_id="pr-7")))
    sig = bundle["rubric_signal"]["pr-7"]
    assert {c["category"] for c in sig["rubric"]} == {"TF", "TA", "TG", "PA"}
    assert {f["criterion"] for f in sig["criteria_facts"]} == {c["name"] for c in sig["rubric"]}
    for f in sig["criteria_facts"]:
        assert "score" not in f and "met" not in f and "reward" not in f   # facts only, never a reward


def test_run_metrics_carries_effort_fields(make_trace):
    """The reward-free effort metrics a trainer shapes into a reward: the fields must be present and the deterministic ones correct (a 2-step trace is far below the 25-iteration cap, no circuit breaks)."""
    runs = load_runs(make_trace(run_id="pr-11"))
    metrics = export_dataset(runs)["metrics"]["pr-11"]
    for key in ("steps", "scan_calls", "deep_classify_calls", "deep_classify_circuit_breaks",
                "analyst_calls", "analyst_failures", "fetches", "skill_reads", "elapsed_s",
                "hit_iteration_cap"):
        assert key in metrics, key
    assert metrics["hit_iteration_cap"] is False
    assert metrics["deep_classify_circuit_breaks"] == 0
    assert metrics["scan_calls"] >= 1
    assert metrics["skill_reads"] >= 1


def test_analyst_counts_split_answered_from_refused_escalations():
    """`analyst_calls` counts escalations that got a response; a provider-refused one (`cause="endpoint"`) is a failure, and none is a 0."""
    events = [{"type": "run_start", "payload": {"meta": {}}},
              {"type": "sub_call", "payload": {"input": "q1", "processed": "a1", "cause": "ok"}},
              {"type": "sub_call", "payload": {"input": "q2", "error": "APIConnectionError", "cause": "endpoint"}}]
    assert analyst_counts(events) == (1, 1)
    assert analyst_counts(events[:2]) == (1, 0)
