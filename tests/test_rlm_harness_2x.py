"""What rlm-harness 2.x (dspy 3.5) changes for diff-sentry, pinned.

- `setup` pins dspy's sandbox sub-agents OFF on the proxy and the subscription path, and passes the endpoint's wire dialect (`DS_ENDPOINT_DIALECT`) through.
- A role setting no request could carry stops the process at startup (`detect.check_roles`), on the thread that later runs the model.
- The planner request on the wire: the token-cap field per dialect, and the JSON adapter's schema, whose reasoning field dspy 3.5 names `plan`.
- The analyst intercept records dspy 3.5's list-prompt call shape (an lm15 `Request`).

No model, and no network beyond 127.0.0.1, except the opt-in sandbox test (`DS_SANDBOX=1`).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from diff_sentry.config import DetectConfig

_PROXY = {"base_url": "http://127.0.0.1:9/v1", "api_key": "k"}
SUB_AGENT_PARAGRAPH = "Sub-agents (dspy):"   # what dspy adds to the planner prompt when sub-agents are on


def _cfg(**kw) -> DetectConfig:
    base = {"main_model": "planner-id", "sub_model": "analyst-id", "classifier_model": "c", "interpreter": "mock",
            **_PROXY}
    return DetectConfig(**{**base, **kw})


# ---- config: the endpoint's dialect is diff-sentry's own knob ----


def test_endpoint_dialect_from_env(monkeypatch):
    # `setup` builds RLMConfig itself, so rlm-harness never reads RLM_ENDPOINT_DIALECT here.
    monkeypatch.setenv("DS_ROOT_LM", "p")
    monkeypatch.setenv("DS_SUB_LM", "a")
    assert DetectConfig.from_env().endpoint_dialect == "openai"
    monkeypatch.setenv("DS_ENDPOINT_DIALECT", " vLLM ")
    assert DetectConfig.from_env().endpoint_dialect == "vllm"
    monkeypatch.setenv("DS_ENDPOINT_DIALECT", "smoke-signals")
    with pytest.raises(ValueError, match="^DS_ENDPOINT_DIALECT: "):
        DetectConfig.from_env()


# ---- setup(): sub-agents pinned off, dialect passed through ----


def test_setup_pins_sub_agents_off_and_passes_the_dialect():
    import dspy
    from rlm_harness import get_config, get_sub_lm

    from diff_sentry.detect import setup

    setup(_cfg(endpoint_dialect="vllm"))
    cfg = get_config()
    assert cfg.sandbox_sub_agents is False
    assert cfg.max_retries == 1                                     # the HARD budget is unchanged
    assert cfg.endpoint_dialect == "vllm"
    assert dspy.settings.lm.model == "hosted_vllm/planner-id"       # the dialect reached the built LM
    assert get_sub_lm().model == "hosted_vllm/analyst-id"


def test_setup_keeps_sub_agents_off_on_the_subscription_path(monkeypatch):
    # The subscription path injects ClaudeAgentLM for both roles; the pin must not depend on configure() building the LMs.
    import dspy

    pytest.importorskip("claude_agent_sdk")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)          # ClaudeAgentLM refuses to start with it set
    from rlm_harness import ClaudeAgentLM, get_config, get_sub_lm

    from diff_sentry.detect import setup

    setup(DetectConfig(main_model="claude-agent-sdk/planner-id", sub_model="claude-agent-sdk/analyst-id",
                       classifier_model="c", interpreter="mock"))
    assert isinstance(dspy.settings.lm, ClaudeAgentLM)
    assert isinstance(get_sub_lm(), ClaudeAgentLM)
    assert get_config().sandbox_sub_agents is False


def test_the_sub_agent_facade_installs_only_when_the_pin_is_lifted():
    """The ON control for `test_detect.test_program_offers_no_sub_agents`: the same facade, with the pin lifted by hand (setup() cannot lift it), installs the host bridges and returns the paragraph, so the OFF assertion there is a measurement. Reaches into dspy's RLM internals on purpose."""
    import dataclasses

    import rlm_harness
    from dspy.predict.rlm import INTERPRETER_TOOL, LM_TOOL, _LLMCallBudget

    from diff_sentry.detect import ClassifyChange, setup

    cfg = _cfg()
    setup(cfg)
    rlm_harness.configure(dataclasses.replace(rlm_harness.get_config(), sandbox_sub_agents=True))
    task = ClassifyChange(config=cfg)
    rlm = task._build_rlm()
    try:
        repl = rlm._interpreter_factory()
        with rlm._setup_facade(repl, _LLMCallBudget(8), rlm._interpreter_factory, False) as rules:
            assert SUB_AGENT_PARAGRAPH in rules
            assert LM_TOOL in repl.tools and INTERPRETER_TOOL in repl.tools
    finally:
        task._teardown_interpreter()


# ---- startup: a role setting no request could carry stops the process ----


def test_check_roles_refuses_an_option_the_native_engine_would_not_send():
    from diff_sentry.detect import check_roles

    # The kit names its own settings; the refusal a diff-sentry user reads names theirs.
    with pytest.raises(ValueError) as exc:
        check_roles(_cfg(planner_lm_kwargs={"extra_body": {"thinking_token_budget": 8192}}))
    message = str(exc.value)
    assert message.startswith("The planner LM ")
    assert 'install diff-sentry[litellm] and add "engine": "litellm" to DS_ROOT_LM_KWARGS' in message
    assert "rlm-harness" not in message and "main_lm_kwargs" not in message


def test_check_roles_names_the_analyst_setting():
    from diff_sentry.detect import check_roles

    with pytest.raises(ValueError, match=r'^The analyst LM .* to DS_SUB_LM_KWARGS\.$'):
        check_roles(_cfg(analyst_lm_kwargs={"top_k": 20}))


def test_check_roles_refuses_the_litellm_engine_without_litellm(monkeypatch):
    from rlm_harness import _dspy_compat

    from diff_sentry.detect import check_roles

    monkeypatch.setattr(_dspy_compat, "litellm_installed", lambda: False)
    with pytest.raises(ImportError, match=r"pip install 'diff-sentry\[litellm\]'"):
        check_roles(_cfg(planner_lm_kwargs={"engine": "litellm",
                                            "extra_body": {"thinking_token_budget": 8192}}))


def _refused_roles_env(monkeypatch):
    from tests.test_config import _DS_ENV

    for name in _DS_ENV:
        monkeypatch.delenv(name, raising=False)
    for name, value in {"DS_ROOT_LM": "p", "DS_SUB_LM": "a", "DS_CLASSIFIER_LM": "c",
                        "DS_BASE_URL": _PROXY["base_url"], "DS_API_KEY": "k",
                        "DS_ROOT_LM_KWARGS": '{"extra_body":{"thinking_token_budget":8192}}'}.items():
        monkeypatch.setenv(name, value)


def _never(*a, **kw):
    raise AssertionError("ingested after a refused role setting")


@pytest.mark.parametrize("argv", [["pr", "acme/widgets", "7"], ["issue", "acme/widgets", "7"],
                                  ["classify", "missing.json"]])
def test_a_refused_role_setting_exits_2_before_ingest(monkeypatch, tmp_path, capsys, argv):
    # `pr`/`issue` would call gh, and the classify payload does not exist: exit 2 proves the role check ran first.
    from diff_sentry import cli, ingest

    _refused_roles_env(monkeypatch)
    monkeypatch.setattr(ingest, "pr_event", _never)
    monkeypatch.setattr(ingest, "issue_event", _never)
    monkeypatch.setattr(ingest, "event_from_payload", _never)
    monkeypatch.chdir(tmp_path)
    assert cli.main([*argv, "--out", str(tmp_path / "o")]) == 2
    assert capsys.readouterr().err.startswith(f"{argv[0]}: The planner LM ")


@pytest.mark.parametrize("once", [True, False])
def test_watch_exits_2_on_a_refused_role_setting(monkeypatch, tmp_path, capsys, once):
    # `--once` checks on the main thread before it opens the state; serve mode fails the worker's preflight.
    import signal

    from diff_sentry import cli, watch

    _refused_roles_env(monkeypatch)
    monkeypatch.setattr(watch.Watcher, "recover", _never)
    monkeypatch.setattr(watch.Watcher, "import_hand_overs", _never)
    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        code = cli.main(["watch", "--queue-only", "--no-emit", "--state", str(tmp_path / "s"),
                         "--out", str(tmp_path / "o"), *(["--once"] if once else [])])
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    assert code == 2
    assert capsys.readouterr().err.startswith("watch: The planner LM ")
    assert (tmp_path / "s").exists() is not once


# ---- the watcher's preflight runs on the worker thread ----


def test_a_failed_preflight_stops_serve_before_it_polls(tmp_path):
    from diff_sentry.watch import PreflightFailed, WatchConfig, Watcher

    listed = []

    def list_api(*a, **kw):
        listed.append(a)
        raise AssertionError("polled after a failed preflight")

    def preflight():
        raise ValueError("the planner's options cannot be sent")

    w = Watcher(WatchConfig(repos=("acme/widgets",), state_dir=str(tmp_path / "s"), out_dir=str(tmp_path / "o")),
                _cfg(), list_api=list_api, api=lambda *a, **kw: None)
    try:
        with pytest.raises(PreflightFailed, match="cannot be sent") as exc:
            w.serve(preflight=preflight)
        assert isinstance(exc.value.__cause__, ValueError)
        assert listed == []
    finally:
        w.close()


_OWNER_SCRIPT = textwrap.dedent("""
    import json, sys, threading
    import dspy
    from diff_sentry.config import DetectConfig
    from diff_sentry.detect import check_roles, setup
    from diff_sentry.watch import WatchConfig, Watcher

    def cfg(model):
        return DetectConfig(main_model=model, sub_model=model, classifier_model="c", interpreter="mock",
                            base_url="http://127.0.0.1:9/v1", api_key="k")

    main_first, state, out = sys.argv[1] == "main-first", sys.argv[2], sys.argv[3]
    if main_first:                      # the control: something on the main thread configured dspy first
        setup(cfg("startup"))
    w = Watcher(WatchConfig(repos=(), queue_only=True, state_dir=state, out_dir=out), cfg("startup"))
    seen = {}

    def preflight():
        check_roles(cfg("startup"))
        seen["thread"] = threading.current_thread().name
        setup(cfg("per-run"))           # what each run's `cli.run` does on this thread
        seen["model"] = dspy.settings.lm.model
        w.stop()

    try:
        w.serve(preflight=preflight)
    finally:
        w.close()
    print(json.dumps(seen))
""")


@pytest.mark.parametrize(("order", "model"), [("worker", "openai/per-run"), ("main-first", "openai/startup")])
def test_the_preflight_leaves_the_worker_thread_owning_dspy(tmp_path, order, model):
    """In a fresh process (dspy's configuration owner is process-wide, and this test process's main thread already owns it): after the preflight, a per-run `setup` on the worker thread installs its own LM. The control shows why the preflight must not move to the main thread: there, the worker's later `setup` silently keeps the startup LM."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DS_", "RLM_"))}
    done = subprocess.run([sys.executable, "-c", _OWNER_SCRIPT, order, str(tmp_path / "s"), str(tmp_path / "o")],
                          capture_output=True, text=True, timeout=120, env=env, cwd=os.getcwd())
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen["thread"] == "diff-sentry-worker"
    assert seen["model"] == model


# ---- the planner request on the wire (proxy path) ----


@pytest.fixture
def stub():
    bodies: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            bodies.append(body)
            reply = json.dumps({"plan": "submit", "code": "SUBMIT(verdict={})"})
            out = json.dumps({
                "id": "1", "object": "chat.completion", "created": 0, "model": body.get("model"),
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": reply}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/v1", bodies
    server.shutdown()


def _benign() -> dict:
    from tests.conftest import BENIGN_SELF_REPORT

    return BENIGN_SELF_REPORT


@pytest.mark.parametrize(("dialect", "cap_key", "absent_key"), [
    ("openai", "max_completion_tokens", "max_tokens"),
    ("vllm", "max_tokens", "max_completion_tokens"),
])
def test_planner_request_on_the_wire(stub, dialect, cap_key, absent_key):
    # `plan` is dspy 3.5's wire name for the planner's reasoning field; a dspy minor bump may break this, and the fix is to re-measure the wire, not to relax the check.
    from rlm_harness.testing import ScriptedInterpreter, submit

    from diff_sentry.detect import ClassifyChange, setup

    base_url, bodies = stub
    cfg = _cfg(base_url=base_url, endpoint_dialect=dialect, planner_max_tokens=16384)
    setup(cfg)
    task = ClassifyChange(config=cfg, interpreter=ScriptedInterpreter([submit({"verdict": _benign()})]))
    assert task.run(event="a change").verdict == "benign"

    body = bodies[0]
    assert body["model"] == "planner-id"
    assert body[cap_key] == 16384 and absent_key not in body
    assert body["response_format"]["type"] == "json_schema"
    assert set(body["response_format"]["json_schema"]["schema"]["properties"]) == {"plan", "code"}


def test_a_list_prompt_escalation_is_recorded(monkeypatch, tmp_path):
    # dspy 3.5 hands a list-prompt `llm_query` to the analyst as an lm15 Request, not a string; the kit's intercept, which ClassifyChange installs, records it as a sub_call.
    import dspy
    from dspy.adapters.base import Prompt
    from dspy.clients.requests import build_request
    from dspy.lm15 import Message, TextPart
    from rlm_harness import TraceRecorder
    from rlm_harness.trace import load_events

    from diff_sentry import detect

    sent = []

    class Analyst:
        model = "analyst-id"

        def __call__(self, *args, **kwargs):
            sent.append(args)
            return ["no"]

    detect.setup(_cfg())
    monkeypatch.setattr(detect, "get_sub_lm", lambda: Analyst())
    task = detect.ClassifyChange(config=_cfg())
    lm = dspy.LM("openai/x", api_key="k", api_base=_PROXY["base_url"], model_type="chat")
    request = build_request(lm, Prompt(messages=(Message.user((TextPart(text="is this a dropper?"),)),)))
    path = str(tmp_path / "t.jsonl")
    with TraceRecorder(path, run_id="r"):
        assert task._sub_lm(request) == ["no"]
    assert sent == [(request,)]
    subs = [e for e in load_events(path, "r") if e["type"] == "sub_call"]
    assert len(subs) == 1 and "is this a dropper?" in json.dumps(subs[0]["payload"])


# ---- opt-in: the sub-agent paragraph on the wire, on the real sandbox ----


@pytest.mark.skipif(os.getenv("DS_SANDBOX") != "1", reason="opt-in: DS_SANDBOX=1 (needs Deno and, on first use, network)")
@pytest.mark.skipif(shutil.which("deno") is None, reason="the pyodide sandbox needs deno")
@pytest.mark.parametrize("sub_agents", [False, True])
def test_sub_agent_paragraph_on_the_wire_follows_the_pin(stub, sub_agents):
    """On the REAL sandbox `setup` builds from `config.interpreter` (no injected interpreter: the kit applies the pin only to an interpreter it builds). OFF, the paragraph never reaches the planner; ON (a config built by hand, since setup() cannot lift the pin) is the control that makes the absence a measurement."""
    import rlm_harness
    from rlm_harness import RLMConfig

    from diff_sentry.detect import ClassifyChange, setup

    base_url, bodies = stub
    cfg = _cfg(base_url=base_url, interpreter="pyodide", enable_skills=False)
    setup(cfg)
    if sub_agents:
        rlm_harness.configure(RLMConfig(main_model="planner-id", sub_model="analyst-id", base_url=base_url,
                                        api_key="k", interpreter="pyodide", max_iterations=2,
                                        sandbox_sub_agents=True))
    task = ClassifyChange(config=cfg)
    try:
        task.run(event="a change")
    except Exception:  # noqa: BLE001,S110 (the stub's SUBMIT({}) is not a verdict; only the request matters)
        pass
    assert bodies, "the planner was never called"
    assert (SUB_AGENT_PARAGRAPH in json.dumps(bodies[0]["messages"])) is sub_agents
