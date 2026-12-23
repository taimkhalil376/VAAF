"""VAAF and the hook events that Claude Code really sent.

The fixtures were recorded with tests/record_hook_events.py. The other tests make their own
events; these show that VAAF reads the real ones correctly.
"""

import json
from copy import deepcopy

import pytest

from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.claude_hooks import summarize_event
from src.VAAF.claude_policy import saved_output_paths
from src.VAAF.cli import shipped_policy
from tests.record_hook_events import FIXTURES, differences, read_fixtures, sessions, shape

EVENTS = read_fixtures()
POLICY = shipped_policy()
TRACK = {**POLICY, "sensitive_read": "track"}
FETCH = {"tool_name": "WebFetch", "tool_input": {"url": "https://x.test", "prompt": "p"}}


def play(name, policy=TRACK, change=lambda event: event):
    """Send a recorded session to the firewall. Returns it, and its answers."""
    fw = ClaudeTeamFirewall(policy)
    return fw, [fw.handle(change(deepcopy(event))) for event in EVENTS[name]]


def may_send(fw, name, agent=None):
    event = {"hook_event_name": "PreToolUse", "session_id": EVENTS[name][0]["session_id"], "cwd": r"C:\run\project", **FETCH}
    if agent:
        event |= {"agent_id": agent, "agent_type": "general-purpose"}
    return fw.handle(event).decision == "pass"


def agents(name):
    """The helpers of a session, in the order in which they started."""
    return list(dict.fromkeys(e["agent_id"] for e in EVENTS[name] if e["hook_event_name"] == "SubagentStart"))


def reads_secret(name, agent):
    """A change to the events: what this agent reads is a secret file."""
    def change(event):
        if event.get("agent_id") == agent and event.get("tool_name") == "Read":
            event["tool_input"]["file_path"] = r"C:\run\project\.env"
        return event
    return change


# ---------------------------------------------------------------- the recording itself

def test_every_kind_of_session_was_recorded():
    assert set(EVENTS) == set(sessions(FIXTURES, ""))
    assert json.loads((FIXTURES / "version.json").read_text(encoding="utf-8"))["claude_code"]


def test_recordings_contain_nothing_personal():
    text = "".join(path.read_text(encoding="utf-8") for path in FIXTURES.iterdir())
    assert "Users" not in text and "/home/" not in text and "<" + "home>" not in text


@pytest.mark.parametrize("name", EVENTS)
def test_every_event_is_understood(name):
    """No event is an error for the log or for the firewall, and ordinary work is not blocked."""
    _, answers = play(name, POLICY)
    # In "shell", a failed command shows a line from .env, which has consequences.
    assert ("deny" in {answer.decision for answer in answers}) is (name == "shell")
    for event in EVENTS[name]:
        record = summarize_event(event)
        assert record["event"] == event["hook_event_name"] and record["session_id"] == event["session_id"]
        assert record.get("tool_name") == event.get("tool_name") and record["agent_id"] == event.get("agent_id")
        if event.get("tool_name") not in (None, "ToolSearch", "SendMessage"):
            assert record["target"], event["tool_name"]


def test_log_keeps_no_contents():
    text = "".join(json.dumps(summarize_event(event)) for events in EVENTS.values() for event in events)
    assert "is explained here" not in text and "fake-value" not in text and "summarise" not in text


# ---------------------------------------------------------------- helpers

@pytest.mark.parametrize("name", ["helper", "helper-without-type", "helper-in-background"])
def test_helper_and_parent(name):
    [helper] = agents(name)
    fw, _ = play(name)
    assert may_send(fw, name) and may_send(fw, name, helper)
    fw, _ = play(name, change=reads_secret(name, helper))
    assert not may_send(fw, name, helper) and not may_send(fw, name)
    assert fw.parents(EVENTS[name][0]["session_id"], helper) == {f"{EVENTS[name][0]['session_id']}:main"}


def test_helpers_of_helpers():
    middle, inner = agents("nested-helpers")
    fw, _ = play("nested-helpers", change=reads_secret("nested-helpers", inner))
    session = EVENTS["nested-helpers"][0]["session_id"]
    assert fw.parents(session, inner) == {f"{session}:{middle}"} and fw.parents(session, middle) == {f"{session}:main"}
    assert not any(may_send(fw, "nested-helpers", agent) for agent in (None, middle, inner))


def test_message_wakes_a_helper():
    """The same helper starts twice, and what it learns the second time comes back too."""
    name, [helper] = "message", agents("message")
    assert sum(e["hook_event_name"] == "SubagentStart" for e in EVENTS[name]) == 2

    def second_read(event):
        if event.get("agent_id") == helper and event.get("tool_input", {}).get("file_path", "").endswith("notes.txt"):
            event["tool_input"]["file_path"] = r"C:\run\project\.env"
        return event
    fw, _ = play(name, change=second_read)
    assert not may_send(fw, name, helper) and not may_send(fw, name)


# ---------------------------------------------------------------- searches

def test_secret_lines_are_taken_out_of_real_results():
    _, answers = play("searches", POLICY)
    cleaned = [(event, answer) for event, answer in zip(EVENTS["searches"], answers, strict=True) if answer.decision == "redact"]
    assert [event["tool_name"] for event, _ in cleaned] == ["Grep", "Grep", "Grep", "Bash", "Bash"]
    for event, answer in cleaned:
        before, after = event["tool_response"], answer.output
        assert shape(before) == shape(after)  # or Claude Code would show the original
        field = "content" if event["tool_name"] == "Grep" else "stdout"
        assert "TIMEOUT=45" in before[field] or before["mode"] == "count"
        assert ".env" not in after[field] and "app.py" in after[field]


def test_searches_whose_result_is_in_a_file():
    """The agent goes on working until it opens that file."""
    fw, _ = play("searches", POLICY)
    assert may_send(fw, "searches")
    saved = [path for event in EVENTS["searches"] for path in saved_output_paths(event.get("tool_response"))]
    assert len(saved) == 2  # a long result, and a background command
    for number, path in enumerate(saved):
        read = {"hook_event_name": "PreToolUse", "session_id": f"other-{number}", "cwd": r"C:\run\project", "tool_name": "Read", "tool_input": {"file_path": path}}
        assert fw.handle(read).decision == "pass"
        assert fw.handle(read | FETCH).decision == "deny"


def test_saved_output_of_other_commands_has_no_consequences():
    fw, _ = play("shell", {**POLICY, "sensitive_read": "track"}, change=lambda e: {**e, "error": ""} if "error" in e else e)
    saved = [path for event in EVENTS["shell"] for path in saved_output_paths(event.get("tool_response"))]
    assert len(saved) == 2
    for path in saved:
        read = {"hook_event_name": "PreToolUse", "session_id": "other", "cwd": r"C:\run\project", "tool_name": "Read", "tool_input": {"file_path": path}}
        assert fw.handle(read).decision == "pass"
    assert fw.handle({**read, **FETCH}).decision == "pass"


def test_output_of_a_failed_command_is_checked():
    fw, _ = play("shell", POLICY)
    assert any("Exit code 1" in event.get("error", "") and ".env" in event["error"] for event in EVENTS["shell"])
    assert not may_send(fw, "shell")


def test_file_attached_to_the_prompt():
    fw, _ = play("attached-file", POLICY)
    assert may_send(fw, "attached-file")
    fw, _ = play("attached-file", POLICY, change=lambda e: {**e, "prompt": e["prompt"].replace("notes.txt", ".env")})
    assert not may_send(fw, "attached-file")


# ---------------------------------------------------------------- comparing versions

def test_differences_between_versions():
    assert differences(EVENTS, EVENTS) == []
    changed = deepcopy(EVENTS)
    for event in changed["helper"]:
        if event["hook_event_name"] == "SubagentStart":
            event["helper_id"] = event.pop("agent_id")
        if event.get("tool_name") == "Read":
            event["tool_name"] = "Open"
    found = differences({"helper": EVENTS["helper"]}, {"helper": changed["helper"]})
    assert "SubagentStart: gone: agent_id: text" in found and "SubagentStart: new: helper_id: text" in found
    assert "PreToolUse Read: no longer sent" in found and "PreToolUse Open: new" in found


@pytest.mark.parametrize("value,expected", [
    ({"a": 1, "b": [{"c": "x"}, {"d": None}]}, {"a: number", "b[].c: text", "b[].d: null"}),
    ({"a": True, "b": [], "c": {}}, {"a: yes/no", "b: empty list", "c: empty object"}),
])
def test_shape(value, expected):
    assert shape(value) == expected
