"""The adapter for the Claude Agent SDK, without the SDK.

The leak tests for teams run here a second time, through the adapter. The real SDK is
tested in test_real_agent_sdk.py.
"""

import json
import sys
from copy import deepcopy
from dataclasses import dataclass, field
from types import ModuleType, SimpleNamespace

import anyio
import pytest

import tests.test_claude_firewall as team
from src.VAAF import cli
from src.VAAF.agent_sdk import create_firewall, vaaf_hooks
from src.VAAF.claude_events import handle_event
from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.claude_hooks import HookLog
from src.VAAF.claude_settings import ENFORCE_EVENTS
from src.VAAF.models import SENSITIVE

# Collected again in this file, where `fw` and ClaudeTeamFirewall go through the adapter.
from tests.test_claude_firewall import (  # noqa: F401
    claude_policy,
    shipped_policy,
    test_background_helper_handback,
    test_concurrent_events_do_not_lose_labels,
    test_files_attached_to_a_prompt,
    test_helper_inherits_parent_labels,
    test_helper_reads_secret_and_reports_back_foreground,
    test_malformed_events_raise,
    test_nested_helper_report_flows_up_two_levels,
    test_one_bash_command_that_reads_secrets_is_denied_even_for_a_clean_agent,
    test_only_team_tracking_stops_a_secret_that_moved,
    test_per_agent_mode_still_restricts_the_agent_that_read_the_secret,
    test_reading_a_sensitive_agents_transcript,
    test_search_results_from_a_sensitive_file_label_the_agent,
    test_secret_passed_through_a_shared_file,
    test_send_message_to_a_named_teammate,
    test_sensitive_agent_cannot_message_someone_unknown,
    test_sessions_are_isolated,
    test_sibling_helpers_stay_independent,
    test_unrelated_clean_helpers_remain_usable,
)
from tests.test_hook_fixtures import EVENTS


@dataclass
class HookMatcher:
    """As in claude_agent_sdk 0.2.204."""
    matcher: str | None = None
    hooks: list = field(default_factory=list)
    timeout: float | None = None
    on_failure: str | None = None


@pytest.fixture(autouse=True)
def sdk(monkeypatch):
    module = ModuleType("claude_agent_sdk")
    module.HookMatcher = HookMatcher
    monkeypatch.setitem(sys.modules, "claude_agent_sdk", module)
    monkeypatch.setattr(team, "ClaudeTeamFirewall", lambda policy: ThroughSdk(ClaudeTeamFirewall(policy)))
    return module


class ThroughSdk:
    """Looks like a firewall, but every event goes the way that the SDK sends it."""

    def __init__(self, firewall, log=None):
        self.firewall, self.hooks = firewall, vaaf_hooks(firewall, log)

    def __getattr__(self, name):
        return getattr(self.firewall, name)

    def answer(self, event):
        name = event.get("hook_event_name", "PreToolUse") if isinstance(event, dict) else "PreToolUse"
        [matcher] = self.hooks[name]
        [callback] = matcher.hooks
        tool_use_id = event.get("tool_use_id") if isinstance(event, dict) else None
        if isinstance(event, dict) and event.get("transcript_path") == "/t":
            # A real path has a folder of projects. For /t that would be /, with folders nobody may open.
            event = {**event, "transcript_path": "/none/projects/p/t.jsonl"}
        answer = anyio.run(callback, deepcopy(event), tool_use_id, {"signal": None})
        assert isinstance(answer, dict)  # None would count as a failed hook
        return json.loads(json.dumps(answer))

    def handle(self, event):
        output = self.answer(event).get("hookSpecificOutput", {})
        decision = output.get("permissionDecision") or ("redact" if "updatedToolOutput" in output else "pass")
        return SimpleNamespace(decision=decision, reason=output.get("permissionDecisionReason", ""))


@pytest.fixture
def fw(claude_policy):  # noqa: F811
    return ThroughSdk(ClaudeTeamFirewall(claude_policy))


# ---------------------------------------------------------------- the same as over HTTP

@pytest.mark.parametrize("mode", ["deny", "ask", "track"])
@pytest.mark.parametrize("name", EVENTS)
def test_recorded_events_get_the_same_answers_as_from_the_server(name, mode):
    policy = {**cli.shipped_policy(), "sensitive_read": mode}
    server, app = ClaudeTeamFirewall(policy), ThroughSdk(ClaudeTeamFirewall(policy))
    for event in EVENTS[name]:
        assert app.answer(event) == (handle_event(deepcopy(event), server, None, "test").response() or {})


def test_files_are_looked_up_on_disk(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "credentials.json").write_text("x")
    event = {**team.bash("cat config/*"), "cwd": str(tmp_path)}
    assert ThroughSdk(ClaudeTeamFirewall(cli.shipped_policy())).handle(event).decision == "deny"


def test_events_are_logged(tmp_path):
    log = tmp_path / "events.jsonl"
    app = ThroughSdk(ClaudeTeamFirewall(cli.shipped_policy()), HookLog(str(log)))
    app.handle(team.read(team.ENV))
    [line] = map(json.loads, log.read_text(encoding="utf-8").splitlines())
    assert (line["received_by"], line["tool_name"], line["verdict"]) == ("agent_sdk", "Read", "deny")


def test_a_broken_log_does_not_change_the_answer(tmp_path):
    app = ThroughSdk(ClaudeTeamFirewall(cli.shipped_policy()), HookLog(str(tmp_path / "missing" / "events.jsonl")))
    assert app.handle(team.read(team.ENV)).decision == "deny"


# ---------------------------------------------------------------- hooks and failures

def test_every_event_that_matters_has_a_hook():
    hooks = vaaf_hooks(create_firewall())
    assert set(hooks) == set(ENFORCE_EVENTS)
    assert all(matcher.matcher is None and matcher.timeout for [matcher] in hooks.values())
    assert {event for event, [matcher] in hooks.items() if matcher.on_failure == "block"} == {"PreToolUse", "UserPromptSubmit"}


def test_errors_reach_the_sdk(monkeypatch):
    """The SDK blocks the call then. An empty answer would let it through."""
    firewall = create_firewall()
    monkeypatch.setattr(firewall, "handle", lambda payload: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        ThroughSdk(firewall).answer(team.fetch())


def test_an_sdk_that_cannot_block_on_failure_is_refused(sdk):
    @dataclass
    class OldHookMatcher:
        matcher: str | None = None
        hooks: list = field(default_factory=list)
        timeout: float | None = None
    sdk.HookMatcher = OldHookMatcher
    with pytest.raises(ImportError, match="0.2.177 or later"):
        vaaf_hooks(create_firewall())


def test_a_missing_sdk_is_explained(monkeypatch):
    monkeypatch.setitem(sys.modules, "claude_agent_sdk", None)
    with pytest.raises(ImportError, match="pip install"):
        vaaf_hooks(create_firewall())


@pytest.mark.parametrize("wrong", [None, {}, "policy.json"])
def test_only_a_firewall_is_accepted(wrong):
    with pytest.raises(TypeError):
        vaaf_hooks(wrong)


# ---------------------------------------------------------------- creating the firewall

def test_shipped_rules_by_default():
    app = ThroughSdk(create_firewall())
    assert app.handle(team.read(team.ENV)).decision == "deny"
    assert app.handle(team.fetch()).decision == "pass"


def test_own_rules_and_saved_labels(tmp_path):
    policy, state = tmp_path / "policy.json", tmp_path / "state.db"
    policy.write_text(json.dumps({**cli.shipped_policy(), "sensitive_read": "track"}), encoding="utf-8")
    first = create_firewall(policy, state)
    assert ThroughSdk(first).handle(team.read(team.ENV)).decision == "pass"
    first.close()
    second = create_firewall(str(policy), str(state))
    assert second.labels(team.S) == {SENSITIVE}
    assert ThroughSdk(second).handle(team.fetch()).decision == "deny"
    second.close()
