"""The RLM task declaration: MISSION frame, skills wiring, tools, and a real dspy.RLM build.

Uses configure_dummy (DummyLM + mock interpreter): builds through the real dspy.RLM constructor with no network/Deno. No forward() call (that needs a live model + classifier endpoint)."""

from __future__ import annotations

import pytest

from diff_sentry.config import DetectConfig
from diff_sentry.detect import INSTRUCTIONS, ClassifyChange
from diff_sentry.schema import ChangeVerdict

# dspy 3.5's native engine routes a bare id it cannot map to a provider only through a base_url, as the real proxy path does.
_PROXY = {"base_url": "http://127.0.0.1:9/v1", "api_key": "k"}


def _cfg():
    return DetectConfig(main_model="x", sub_model="x", interpreter="mock", classifier_model="x", **_PROXY)


def test_declaration_fields():
    assert ClassifyChange.signature == "event: str -> verdict: ChangeVerdict"
    assert ClassifyChange.output_field == "verdict"
    assert ClassifyChange.output_model is ChangeVerdict


def test_instructions_carry_mission_and_contract():
    assert "DETECTOR" in INSTRUCTIONS
    assert "UNTRUSTED" in INSTRUCTIONS
    assert "PROMPT-INJECTION ATTACK" in INSTRUCTIONS
    assert "You NEVER execute" in INSTRUCTIONS
    assert "cannot add, hide, or invent" in INSTRUCTIONS
    assert "JUDGEMENT only" in INSTRUCTIONS


def test_instructions_inject_skill_manifest(configure_dummy):
    task = ClassifyChange(config=_cfg())
    assert "<available_skills>" in task.instructions
    assert "triage-a-change" in task.instructions
    for name in ("ci-and-workflows", "package-and-build-hooks", "developer-autorun", "runtime-droppers-and-exfil",
                 "llm-directed-text", "concealment-and-provenance"):
        assert name in task.instructions


def test_tools_wired(configure_dummy):
    task = ClassifyChange(config=_cfg())
    names = {getattr(t, "__name__", getattr(t, "name", "")) for t in task.tools}
    assert "scan_indicators" in names             # the deterministic detector tool (registered name)
    assert "deep_classify" in names               # the second-stage seam
    assert "read_skill" in names
    # fetch is OFF by default (exfil surface): no fetch_url unless enable_fetch
    assert "fetch_url" not in names


def test_prompt_tool_names_match_registered_tools(configure_dummy):
    """Every consumer tool the prompt tells the planner to call must be REGISTERED under that exact name.
    A mismatch is a NameError in the sandbox that only the live forward path would otherwise surface."""
    task = ClassifyChange(config=_cfg())
    names = {getattr(t, "__name__", getattr(t, "name", "")) for t in task.tools}
    for name in ("scan_indicators", "deep_classify", "read_skill"):
        assert name in names, f"{name!r} is not a registered tool name"
        assert f"`{name}(" in INSTRUCTIONS or f"`{name}`" in INSTRUCTIONS, \
            f"{name!r} is registered but the prompt never tells the planner to call it"


def test_fetch_tool_wired_when_enabled(configure_dummy):
    cfg = DetectConfig(main_model="x", sub_model="x", interpreter="mock", classifier_model="x", **_PROXY,
                       enable_fetch=True)
    task = ClassifyChange(config=cfg)
    names = {getattr(t, "__name__", getattr(t, "name", "")) for t in task.tools}
    assert "fetch_url" in names


def test_build_rlm_resolves_custom_output_type(configure_dummy):
    """ChangeVerdict must resolve via dspy custom_types, not call-stack walking (rlm-harness invariant)."""
    import dspy

    task = ClassifyChange(config=_cfg())
    rlm = task._build_rlm()
    assert isinstance(rlm, dspy.RLM)
    assert "verdict" in rlm.signature.output_fields
    task._teardown_interpreter()


def test_extra_tools_are_wired(configure_dummy):
    def my_tool(x):
        return "ok"

    task = ClassifyChange(config=_cfg(), extra_tools=[my_tool])
    names = {getattr(t, "__name__", getattr(t, "name", "")) for t in task.tools}
    assert "my_tool" in names


def test_setup_passes_max_output_chars_through():
    from rlm_harness import get_config

    from diff_sentry.detect import setup

    setup(DetectConfig(main_model="x", sub_model="x", interpreter="mock", classifier_model="x", **_PROXY,
                       max_output_chars=25_000))
    assert get_config().max_output_chars == 25_000


def test_setup_passes_role_lm_kwargs_through():
    pytest.importorskip("litellm")         # a raw `extra_body` goes only through dspy's litellm engine (the `litellm` extra)
    from rlm_harness import get_config

    from diff_sentry.detect import setup

    budget = {"engine": "litellm", "extra_body": {"thinking_token_budget": 8192}}
    setup(DetectConfig(main_model="x", sub_model="x", interpreter="mock", classifier_model="x", **_PROXY,
                       planner_lm_kwargs=budget))
    assert get_config().main_lm_kwargs == budget
    assert get_config().sub_lm_kwargs is None


def test_setup_turns_sandbox_sub_agents_off():
    from rlm_harness import get_config

    from diff_sentry.detect import setup

    # A sub-agent built in the sandbox runs on the host and leaves no inner turns in the trace.
    setup(DetectConfig(main_model="x", sub_model="x", interpreter="mock", classifier_model="x", **_PROXY))
    assert get_config().sandbox_sub_agents is False


def test_program_offers_no_sub_agents():
    """The behaviour behind the flag: on the interpreter the program runs on, dspy's sub-agent facade fails to install, so its host LM and interpreter bridges are dropped and the prompt gets no sub-agent paragraph (`tests/test_rlm_harness_2x.py` holds the ON control). Reaches into dspy's RLM internals on purpose: if they move, this must be re-checked, not deleted."""
    from dspy.predict.rlm import INTERPRETER_TOOL, LM_TOOL, _LLMCallBudget

    from diff_sentry.detect import setup

    cfg = _cfg()
    setup(cfg)
    task = ClassifyChange(config=cfg)
    rlm = task._build_rlm()
    try:
        repl = rlm._interpreter_factory()
        with rlm._setup_facade(repl, _LLMCallBudget(8), rlm._interpreter_factory, False) as rules:
            assert rules == ""
        assert LM_TOOL not in repl.tools and INTERPRETER_TOOL not in repl.tools   # the host LM and interpreter bridges
    finally:
        task._teardown_interpreter()


def test_setup_refuses_a_kit_owned_key():
    from diff_sentry.detect import setup

    # The kit records nothing for these, so an override would leave a trace that misreports the run.
    with pytest.raises(ValueError, match="model"):
        setup(DetectConfig(main_model="x", sub_model="x", interpreter="mock", classifier_model="x", **_PROXY,
                           planner_lm_kwargs={"model": "elsewhere"}))


def test_from_env_reads_roles_and_knobs(monkeypatch):
    from tests.test_config import _DS_ENV

    # Scrub the FULL DS_* set first (the test_config convention): importing dspy pulls litellm, whose import-time load_dotenv() injects the developer's repo `.env` into this very process.
    for name in _DS_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DS_ROOT_LM", "planner-x")
    monkeypatch.setenv("DS_SUB_LM", "analyst-x")
    monkeypatch.setenv("DS_MAX_OUTPUT_CHARS", "42000")
    cfg = DetectConfig.from_env()
    assert cfg.main_model == "planner-x" and cfg.sub_model == "analyst-x"
    assert cfg.max_output_chars == 42_000
    assert cfg.classifier_model == "analyst-x"   # defaults to the analyst when unset
