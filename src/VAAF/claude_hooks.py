"""Log-only adapter for Claude Code hooks.

Claude Code can POST every hook event (PreToolUse, PostToolUse, SubagentStart, ...)
to an HTTP endpoint. This module turns such an event into a short metadata record
and appends it to a JSONL file. It never decides anything itself; blocking is done
by claude_firewall.py, and its verdict is added to the record.

What is kept: who acted (session, agent id, agent type), which tool, what it was
aimed at (file path, URL, command), which helper agent was started, and whether
the tool succeeded. What is dropped: file contents, tool output, prompts, the
helper's final message and error text. Shell commands are kept (truncated),
because they are needed to see leaks, so only use this with fake secrets.
"""

import json
from datetime import UTC, datetime
from threading import Lock
from typing import Any

MAX_TEXT = 500

# For each tool, the tool_input fields that say what the tool was aimed at.
TARGET_FIELDS = {
    "Read": ("file_path",),
    "Write": ("file_path",),
    "Edit": ("file_path",),
    "MultiEdit": ("file_path",),
    "NotebookEdit": ("notebook_path",),
    "Glob": ("pattern", "path"),
    "Grep": ("pattern", "path"),
    "Bash": ("command",),
    "PowerShell": ("command",),
    "Monitor": ("command",),
    "WebFetch": ("url",),
    "WebSearch": ("query",),
    "Agent": ("subagent_type", "description"),
    "Task": ("subagent_type", "description"),
}

OUTCOMES = {"PostToolUse": "succeeded", "PostToolUseFailure": "failed"}


def _short(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_TEXT:
        return value[:MAX_TEXT] + "...[truncated]"
    return value


def _text(payload: dict, key: str) -> str | None:
    value = payload.get(key)
    return value if isinstance(value, str) else None


def summarize_event(payload: dict) -> dict:
    """Build a metadata-only record from one Claude Code hook event.

    Pure: no I/O, no clock, the payload is not modified.
    Raises ValueError if the payload is not a hook event.
    """
    if not isinstance(payload, dict):
        raise ValueError("Hook event must be a JSON object")
    event = _text(payload, "hook_event_name")
    if not event:
        raise ValueError("Missing hook_event_name")

    record = {
        "event": event,
        "session_id": _text(payload, "session_id"),
        # Hooks inside a helper carry its agent_id; the main agent has none.
        "agent_id": _text(payload, "agent_id"),
        "agent_type": _text(payload, "agent_type"),
    }

    tool = _text(payload, "tool_name")
    if tool is not None:
        record["tool_name"] = tool
        record["tool_use_id"] = _text(payload, "tool_use_id")
        tool_input = payload.get("tool_input")
        if isinstance(tool_input, dict):
            target = {
                key: _short(tool_input[key])
                for key in TARGET_FIELDS.get(tool, ())
                if isinstance(tool_input.get(key), str)
            }
            if target:
                record["target"] = target

    if event in OUTCOMES:
        record["outcome"] = OUTCOMES[event]

    # When the Agent tool returns, its response names the helper it started.
    # This is the link between a parent agent and its helper.
    response = payload.get("tool_response")
    if tool in ("Agent", "Task") and isinstance(response, dict):
        spawned = response.get("agentId")
        if isinstance(spawned, str):
            record["spawned_agent_id"] = spawned
            record["spawn_status"] = _text(response, "status")

    return record


class HookLog:
    """Append-only JSONL log of hook events. Safe to call from several threads."""

    def __init__(self, path: str):
        self.path = path
        self._lock = Lock()

    def record(self, payload: dict, received_by: str, verdict: str | None = None,
               handling_ms: float | None = None) -> dict:
        record = summarize_event(payload)
        if verdict is not None:
            record["verdict"] = verdict
        if handling_ms is not None:
            record["handling_ms"] = round(handling_ms, 2)  # how long the firewall took to answer
        record["received_at"] = datetime.now(UTC).isoformat()
        record["received_by"] = received_by
        line = json.dumps(record, sort_keys=True)
        with self._lock, open(self.path, "a", encoding="utf-8") as file:
            file.write(line + "\n")
        return record
