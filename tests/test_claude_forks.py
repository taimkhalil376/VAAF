"""Labels follow a session that was copied with --fork-session.

Transcripts are written here the way Claude Code writes them. The real thing is tested in
test_real_claude_code.py and test_real_agent_sdk.py.
"""

import json
import threading
import time

import pytest

from src.VAAF import claude_forks
from src.VAAF.claude_events import handle_event
from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.claude_forks import with_original_session
from src.VAAF.claude_policy import COPIED_FROM
from src.VAAF.cli import shipped_policy
from src.VAAF.models import SENSITIVE
from tests.test_claude_firewall import ENV

SEND = {"tool_name": "WebFetch", "tool_input": {"url": "https://x.test", "prompt": "p"}}
READ = {"tool_name": "Read", "tool_input": {"file_path": ENV}}
HELPER = {"agent_id": "a1", "agent_type": "general-purpose"}


class World:
    """A firewall and the folder with Claude Code's transcripts."""

    def __init__(self, projects, state=None, **policy):
        self.projects, self.state = projects, state
        self.policy = {**shipped_policy(), "sensitive_read": "track", **policy}
        self.fw = ClaudeTeamFirewall(self.policy, state)

    def restart(self):
        self.fw.close()
        self.fw = ClaudeTeamFirewall(self.policy, self.state)

    def file(self, session, project="p1"):
        return self.projects / project / f"{session}.jsonl"

    def write(self, session, *messages, project="p1", text=""):
        file = self.file(session, project)
        file.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps({"type": "mode", "sessionId": session})]
        lines += [json.dumps({"type": "user", "message": {"content": text}, "uuid": m, "sessionId": session}) for m in messages]
        file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def event(self, session, name="PreToolUse", project="p1", **fields):
        return handle_event({"hook_event_name": name, "session_id": session, "cwd": "/p",
                             "transcript_path": str(self.file(session, project)), **fields}, self.fw, None, "test").decision

    def prompt(self, session, text="go", **fields):
        return self.event(session, "UserPromptSubmit", prompt=text, **fields)

    def sensitive_original(self, session="a", **where):
        self.prompt(session, **where)
        self.event(session, **READ, **where)
        self.write(session, "m1", "m2", **where)


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(claude_forks, "MAX_WAIT", 0.3)
    return World(tmp_path / "projects")


def test_a_fork_of_a_sensitive_session_is_sensitive(world):
    world.sensitive_original()
    world.prompt("b")
    world.write("b", "m1", "m2", "m3")
    assert world.event("b", **SEND) == "deny"
    assert world.fw.explain("b") == ["is a copy of an agent that has seen a secret"]


def test_the_secret_came_with_the_prompt(world):
    """Then the original has no tool call at all."""
    world.prompt("a", "see @.env")
    world.write("a", "m1")
    world.write("b", "m1", "m2")
    assert world.event("b", **SEND) == "deny"


def test_a_fork_of_a_fork(world):
    world.sensitive_original()
    world.write("b", "m1", "m2", "m3")  # VAAF never hears of this one
    world.write("c", "m1", "m2", "m3", "m4")
    assert world.event("c", **SEND) == "deny"


def test_a_fork_after_compacting_shares_only_the_newer_messages(world):
    world.sensitive_original()
    world.write("a", "m1", "m2", "summary", "m3")
    world.write("b", "summary", "m3", "m4")
    assert world.event("b", **SEND) == "deny"


def test_a_fork_in_another_project_folder(world):
    for number, (original, copy) in enumerate([("p1", "worktree"), ("worktree", "p1")]):
        world.sensitive_original(f"a{number}", project=original)
        world.write(f"a{number}", f"m{number}", project=original)
        world.write(f"b{number}", f"m{number}", "new", project=copy)
        assert world.event(f"b{number}", project=copy, **SEND) == "deny"


def test_any_shared_message_counts(world):
    world.sensitive_original()
    world.write("b", "a0", "m2", "z9")
    assert world.event("b", **SEND) == "deny"


def test_the_first_tool_call_waits_for_the_transcript(world, monkeypatch):
    monkeypatch.setattr(claude_forks, "MAX_WAIT", 5)
    world.sensitive_original()
    world.write("b")  # there, but without a message yet
    writer = threading.Timer(0.2, world.write, ("b", "m1", "m2", "m3"))
    writer.start()
    began = time.monotonic()
    assert world.event("b", **SEND) == "deny"
    assert world.fw.explain("b") == ["is a copy of an agent that has seen a secret"]
    assert time.monotonic() - began < 3
    writer.join()


# ---------------------------------------------------------------- ordinary sessions

def test_a_fork_of_a_harmless_session_is_not_restricted(world):
    world.prompt("a")
    world.write("a", "m1")
    world.sensitive_original("other")
    world.write("other", "x1", "x2")
    world.write("b", "m1", "m2")
    assert world.event("b", **SEND) == "pass"


def test_a_new_session_next_to_a_sensitive_one_is_not_restricted(world):
    world.sensitive_original()
    world.prompt("b")
    world.write("b", "n1")
    assert world.event("b", **SEND) == "pass"


def test_what_the_original_learns_later_does_not_matter(world):
    world.prompt("a")
    world.write("a", "m1")
    world.prompt("b")
    world.write("b", "m1", "m2")
    world.event("a", **READ)
    assert world.event("b", **SEND) == "pass" and world.event("a", **SEND) == "deny"


def test_the_original_is_not_restricted_by_its_fork(world):
    world.prompt("a")
    world.write("a", "m1")
    world.write("b", "m1", "m2")
    world.event("b", **READ)
    assert world.event("a", **SEND) == "pass" and world.event("b", **SEND) == "deny"


def test_the_id_of_a_message_in_a_text_does_not_count(world):
    world.sensitive_original()
    world.write("b", "n1", text='{"uuid": "m1"}')
    assert world.event("b", **SEND) == "pass"


def test_nothing_is_read_and_nobody_waits_without_a_sensitive_session(world, monkeypatch):
    world.prompt("a")
    monkeypatch.setattr(claude_forks, "_originals", lambda *args: 1 / 0)
    assert world.event("b", **SEND) == "pass"


def test_a_session_is_looked_up_once(world, monkeypatch):
    world.sensitive_original()
    world.write("b", "n1")
    assert world.event("b", **SEND) == "pass"
    monkeypatch.setattr(claude_forks, "_originals", lambda *args: 1 / 0)
    assert world.event("b", **SEND) == "pass"


# ---------------------------------------------------------------- when it cannot be found out

def test_without_a_transcript_the_worst_is_assumed(world):
    """--no-session-persistence, for example."""
    world.sensitive_original()
    assert world.event("b", **SEND) == "deny"
    assert "could not read its transcript" in world.fw.explain("b")[0]


def test_without_a_transcript_path_the_worst_is_assumed(world):
    world.sensitive_original()
    event = {"hook_event_name": "PreToolUse", "session_id": "b", **SEND}
    assert handle_event(event, world.fw, None, "test").decision == "deny"


def test_an_unreadable_transcript(world, monkeypatch):
    world.sensitive_original()
    world.write("b", "n1")

    def unreadable(file):
        raise PermissionError(file)
    monkeypatch.setattr(claude_forks, "_message_ids", unreadable)
    assert world.event("b", **SEND) == "deny"


def test_an_original_without_a_transcript_cannot_be_copied(world):
    world.sensitive_original()
    world.file("a").unlink()
    assert world.event("b", **SEND) == "pass"


# ---------------------------------------------------------------- helpers, tasks, restarts

def test_a_helper_that_the_original_was_still_waiting_for(world):
    world.prompt("a")
    world.event("a", tool_name="Agent", tool_input={"prompt": "p", "subagent_type": "general-purpose"}, tool_use_id="t1")
    world.event("a", "SubagentStart", **HELPER)
    world.event("a", **READ, **HELPER)
    world.write("a", "m1")
    world.write("b", "m1", "m2")
    assert world.event("b", **SEND) == "pass"  # its own agent does not know the secret
    assert world.event("b", **SEND, **HELPER) == "deny"
    assert world.event("b", tool_name="SendMessage", tool_input={"to": "a1", "message": "x"}) == "pass"
    world.event("b", "SubagentStop", **HELPER)
    assert world.event("b", **SEND) == "deny"


def test_the_copied_task_list(world):
    world.sensitive_original()
    world.event("a", tool_name="TaskCreate", tool_input={"subject": "x"})
    world.write("b", "m1", "m2")
    world.event("b", tool_name="Read", tool_input={"file_path": "/p/a.py"})
    assert SENSITIVE in world.fw._file_labels[world.fw._task_list("b")]


@pytest.mark.parametrize("before_restart", ["nothing", "prompt"])
def test_a_restart_before_the_first_tool_call(tmp_path, before_restart):
    world = World(tmp_path / "projects", tmp_path / "state.db")
    world.sensitive_original()
    if before_restart == "prompt":
        world.prompt("b")
    world.restart()
    world.write("b", "m1", "m2")
    assert world.event("b", **SEND) == "deny"
    world.restart()
    assert world.event("b", **SEND) == "deny"
    world.fw.close()


def test_baseline_without_propagation(tmp_path, monkeypatch):
    monkeypatch.setattr(claude_forks, "_originals", lambda *args: 1 / 0)  # no reason to look
    world = World(tmp_path / "projects", propagation=False)
    world.sensitive_original()
    world.write("b", "m1", "m2")
    assert world.event("b", **SEND) == "pass" and world.event("c", **SEND) == "pass"


def test_what_the_event_claims_is_dropped(world):
    world.sensitive_original()
    world.write("b", "m1", "m2")
    for name in ("UserPromptSubmit", "PreToolUse"):
        assert world.event("b", name, prompt="p", **SEND, **{COPIED_FROM: []}) == ("pass" if name == "UserPromptSubmit" else "deny")


@pytest.mark.parametrize("payload", [[], None, "x", {}, {"hook_event_name": "PreToolUse"}])
def test_other_input_is_left_alone(world, payload):
    assert with_original_session(payload, world.fw) == payload
