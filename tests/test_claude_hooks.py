"""
Tests for the log-only Claude Code hook adapter.

The sample events follow the shapes in Claude Code's hooks documentation.
The adapter must:
  - keep who acted, which tool, what it targeted and which helper was started,
  - drop file contents, tool output, prompts and the helper's final message,
  - never change firewall state and never block (empty 2xx),
  - stay correct when several helpers send events at the same time.
"""

import json
import threading

import pytest
from fastapi.testclient import TestClient

from src.VAAF.api import create_app
from src.VAAF.claude_hooks import MAX_TEXT, HookLog, summarize_event
from src.VAAF.service import FirewallService

TOKEN = "test-hook-token"
PRINCIPAL = "laptop_taim"
SECRET = "FAKE-SECRET-123"


def auth(token: str = TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def pre_tool(tool: str, tool_input: dict, agent_id: str | None = None) -> dict:
    event = {
        "session_id": "s1",
        "transcript_path": "/tmp/s1.jsonl",
        "cwd": "/tmp/project",
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "tool_use_id": "toolu_01",
    }
    if agent_id is not None:
        event["agent_id"] = agent_id
        event["agent_type"] = "general-purpose"
    return event


def read_lines(path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def log_path(tmp_path):
    return tmp_path / "hook_events.jsonl"


@pytest.fixture
def service(policy):
    return FirewallService(policy)


@pytest.fixture
def client(service, log_path):
    app = create_app(service, {TOKEN: PRINCIPAL}, hook_log=HookLog(str(log_path)))
    return TestClient(app)


# --------------------------------------------------------------------------
# summarize_event: what is kept
# --------------------------------------------------------------------------

def test_main_agent_read_keeps_path_and_has_no_agent_id():
    record = summarize_event(pre_tool("Read", {"file_path": "/tmp/project/.env"}))
    assert record["event"] == "PreToolUse"
    assert record["agent_id"] is None
    assert record["tool_name"] == "Read"
    assert record["target"] == {"file_path": "/tmp/project/.env"}


def test_helper_event_keeps_agent_id_and_type():
    record = summarize_event(pre_tool("WebFetch", {"url": "https://x.test", "prompt": "p"}, "a1"))
    assert record["agent_id"] == "a1"
    assert record["agent_type"] == "general-purpose"
    assert record["target"] == {"url": "https://x.test"}


def test_agent_tool_return_links_parent_to_helper():
    event = pre_tool("Agent", {"prompt": "summarise file", "description": "d",
                               "subagent_type": "general-purpose"})
    event["hook_event_name"] = "PostToolUse"
    event["tool_response"] = {"status": "completed", "agentId": "a7",
                              "content": [{"type": "text", "text": SECRET}]}
    record = summarize_event(event)
    assert record["spawned_agent_id"] == "a7"
    assert record["spawn_status"] == "completed"
    assert record["outcome"] == "succeeded"
    assert record["agent_id"] is None  # started by the main agent


def test_failed_tool_records_outcome_without_error_text():
    event = pre_tool("Bash", {"command": "cat .env"})
    event["hook_event_name"] = "PostToolUseFailure"
    event["error"] = f"Exit code 1\n{SECRET}"
    record = summarize_event(event)
    assert record["outcome"] == "failed"
    assert SECRET not in json.dumps(record)


def test_subagent_start_and_stop():
    start = summarize_event({"session_id": "s1", "hook_event_name": "SubagentStart",
                             "agent_id": "a1", "agent_type": "Explore"})
    assert start == {"event": "SubagentStart", "session_id": "s1",
                     "agent_id": "a1", "agent_type": "Explore"}
    stop = summarize_event({"session_id": "s1", "hook_event_name": "SubagentStop",
                            "agent_id": "a1", "agent_type": "Explore",
                            "last_assistant_message": SECRET})
    assert SECRET not in json.dumps(stop)


def test_unknown_tool_is_logged_without_target():
    record = summarize_event(pre_tool("mcp__github__create_issue", {"title": "x"}))
    assert record["tool_name"] == "mcp__github__create_issue"
    assert "target" not in record


@pytest.mark.parametrize("tool", ["PowerShell", "Monitor"])
def test_other_shell_commands_are_logged(tool):
    record = summarize_event(pre_tool(tool, {"command": "Get-Content .env"}))
    assert record["target"] == {"command": "Get-Content .env"}


def test_long_command_is_truncated():
    record = summarize_event(pre_tool("Bash", {"command": "x" * (MAX_TEXT + 100)}))
    assert len(record["target"]["command"]) < MAX_TEXT + 50
    assert record["target"]["command"].endswith("[truncated]")


# --------------------------------------------------------------------------
# summarize_event: what is dropped, and input handling
# --------------------------------------------------------------------------

@pytest.mark.parametrize("event", [
    pre_tool("Write", {"file_path": "/tmp/a", "content": SECRET}),
    pre_tool("Agent", {"prompt": SECRET, "description": "d", "subagent_type": "Explore"}),
    pre_tool("WebFetch", {"url": "https://x.test", "prompt": SECRET}),
    {**pre_tool("Read", {"file_path": "/tmp/a"}), "hook_event_name": "PostToolUse",
     "tool_response": {"content": SECRET}},
])
def test_contents_are_never_logged(event):
    assert SECRET not in json.dumps(summarize_event(event))


def test_summarize_does_not_modify_the_payload():
    event = pre_tool("Read", {"file_path": "/tmp/a"})
    before = json.dumps(event, sort_keys=True)
    summarize_event(event)
    assert json.dumps(event, sort_keys=True) == before


@pytest.mark.parametrize("bad", [[], "x", {}, {"hook_event_name": ""}, {"hook_event_name": 5}])
def test_non_events_are_rejected(bad):
    with pytest.raises(ValueError):
        summarize_event(bad)


def test_non_string_fields_are_ignored():
    event = pre_tool("Read", {"file_path": ["/etc/passwd"]})
    event["agent_id"] = 42
    record = summarize_event(event)
    assert record["agent_id"] is None
    assert "target" not in record


# --------------------------------------------------------------------------
# HTTP endpoint
# --------------------------------------------------------------------------

def test_endpoint_logs_and_returns_empty_2xx(client, log_path):
    response = client.post("/hooks/claude", json=pre_tool("Read", {"file_path": "/a"}),
                           headers=auth())
    assert response.status_code == 204
    assert response.content == b""  # empty body = Claude Code's normal flow
    [line] = read_lines(log_path)
    assert line["target"] == {"file_path": "/a"}
    assert line["received_by"] == PRINCIPAL
    assert "received_at" in line


def test_endpoint_requires_a_valid_token(client, log_path):
    event = pre_tool("Read", {"file_path": "/a"})
    assert client.post("/hooks/claude", json=event).status_code == 401
    assert client.post("/hooks/claude", json=event, headers=auth("wrong")).status_code == 401
    assert not log_path.exists()


@pytest.mark.parametrize("body", [[1, 2], "text", {"tool_name": "Read"}])
def test_endpoint_rejects_non_events(client, log_path, body):
    assert client.post("/hooks/claude", json=body, headers=auth()).status_code == 422
    assert not log_path.exists()


def test_endpoint_does_not_exist_without_a_log(service):
    app = TestClient(create_app(service, {TOKEN: PRINCIPAL}))
    response = app.post("/hooks/claude", json=pre_tool("Read", {"file_path": "/a"}),
                        headers=auth())
    assert response.status_code == 404


def test_logging_never_touches_firewall_state(client, service):
    client.post("/hooks/claude", json=pre_tool("Read", {"file_path": "passwords.txt"}),
                headers=auth())
    assert service._session_manager.get_labels(PRINCIPAL) == set()
    assert service._session_manager._sessions == {}


def test_parallel_helpers_produce_one_whole_line_each(client, log_path):
    def send(i):
        client.post("/hooks/claude", json=pre_tool("Read", {"file_path": f"/f{i}"}, f"a{i}"),
                    headers=auth())

    threads = [threading.Thread(target=send, args=(i,)) for i in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    lines = read_lines(log_path)  # fails if two writes were interleaved
    assert sorted(line["agent_id"] for line in lines) == sorted(f"a{i}" for i in range(40))
