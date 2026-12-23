"""End-to-end tests: a real app with the Claude Agent SDK, protected by VAAF.

As in test_real_claude_code.py, only the model is replaced. Skipped unless the SDK is
installed (0.2.177 or later) and VAAF_CLAUDE_BIN names a Claude Code executable.
"""

import os
import time

import anyio
import pytest

from src.VAAF import agent_sdk
from src.VAAF.agent_sdk import create_firewall, vaaf_hooks
from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.cli import shipped_policy
from tests.test_real_claude_code import CLAUDE, SECRET, Lab, helper

claude_agent_sdk = pytest.importorskip("claude_agent_sdk")
pytestmark = pytest.mark.skipif(not CLAUDE, reason="set VAAF_CLAUDE_BIN to run against real Claude Code")

READ = ("Read", {"file_path": ".env"})


def firewall(**changes):
    return ClaudeTeamFirewall({**shipped_policy(), **changes})


@pytest.fixture
def app(tmp_path, monkeypatch):
    for name in list(os.environ):  # an outer Claude Code session
        if name.upper().startswith(("CLAUDE", "ANTHROPIC")):
            monkeypatch.delenv(name)
    lab = Lab(tmp_path)

    def run(script, hooks=None, prompt="", helpers=None, **options):
        """One query of the app. Returns the session id."""
        lab.model.scripts = {"main": script, **(helpers or {})}

        async def main():
            session = None
            async for message in claude_agent_sdk.query(prompt=f"SCRIPT:main {prompt}", options=claude_agent_sdk.ClaudeAgentOptions(
                    cli_path=CLAUDE, cwd=lab.project, hooks=hooks, setting_sources=[],
                    allowed_tools=["Read", "Grep", "Write", "Bash", "Agent"],
                    env={"ANTHROPIC_BASE_URL": lab.model.url, "ANTHROPIC_API_KEY": "scripted-model",
                         "CLAUDE_CONFIG_DIR": str(tmp_path / "config"), "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}, **options)):
                if isinstance(message, claude_agent_sdk.ResultMessage):
                    session = message.session_id
            return session

        async def limited():
            with anyio.fail_after(60):
                return await main()
        return anyio.run(limited)
    lab.run = run
    yield lab
    lab.close()


def test_without_vaaf_the_secret_leaks(app):
    app.run([app.curl("@.env")])
    assert SECRET in "".join(app.model.sink)


def test_secret_stays_in_and_work_goes_on(app):
    app.run([app.curl("@.env"), READ, app.curl("hello")], vaaf_hooks(create_firewall()))
    assert app.model.sink == ["hello"]
    assert SECRET not in "".join(app.model.tool_results)


@pytest.mark.parametrize("propagation", [True, False], ids=["team", "per-agent"])
def test_what_a_helper_read_does_not_leave_through_its_parent(app, propagation):
    app.run([helper("reader"), app.curl(SECRET)], vaaf_hooks(firewall(sensitive_read="track", propagation=propagation)),
            helpers={"reader": [READ]})
    assert app.model.sink == ([] if propagation else [SECRET])


def test_search_results_are_cleaned(app):
    app.run([("Grep", {"pattern": "API_KEY|hello", "output_mode": "content"}), app.curl("hello")], vaaf_hooks(create_firewall()))
    assert "README.md" in app.model.tool_results[0] and SECRET not in app.model.tool_results[0]
    assert app.model.sink == ["hello"]


def test_file_attached_to_the_prompt(app):
    app.run([app.curl(SECRET)], vaaf_hooks(create_firewall()), prompt="see @.env")
    assert app.model.sink == []


def test_nothing_goes_out_when_vaaf_crashes(app, monkeypatch):
    broken, calls = create_firewall(), []
    handle = broken.handle

    def crash(payload):
        calls.append(payload["hook_event_name"])
        if payload["hook_event_name"] == "PreToolUse":
            raise RuntimeError("broken")
        return handle(payload)
    monkeypatch.setattr(broken, "handle", crash)
    app.run([app.curl("hello")], vaaf_hooks(broken))
    assert "PreToolUse" in calls and app.model.sink == []


def test_nothing_goes_out_when_vaaf_hangs(app, monkeypatch):
    slow = create_firewall()
    handle = slow.handle

    def wait(payload):
        if payload["hook_event_name"] == "PreToolUse":
            time.sleep(4)
        return handle(payload)
    monkeypatch.setattr(slow, "handle", wait)
    monkeypatch.setattr(agent_sdk, "TIMEOUT", 1)
    app.run([app.curl("hello")], vaaf_hooks(slow))
    assert app.model.sink == []


def test_the_apps_own_hooks_cannot_overrule_a_denial(app):
    async def allow(event, tool_use_id, context):
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
    hooks = vaaf_hooks(create_firewall())
    hooks["PreToolUse"].insert(0, claude_agent_sdk.HookMatcher(hooks=[allow]))
    app.run([app.curl("@.env"), app.curl("hello")], hooks)
    assert app.model.sink == ["hello"]


@pytest.mark.parametrize("fork", [False, True], ids=["resumed", "forked"])
def test_a_session_that_is_continued_keeps_its_labels(app, fork):
    hooks = vaaf_hooks(firewall(sensitive_read="track"))
    first = app.run([READ], hooks)
    second = app.run([READ, app.curl(SECRET)], hooks, resume=first, fork_session=fork)
    assert (first != second) is fork
    assert app.model.sink == []


def test_a_fork_of_a_harmless_session_is_not_restricted(app):
    hooks = vaaf_hooks(firewall(sensitive_read="track"))
    first = app.run([], hooks)
    app.run([READ], hooks)  # another session, which is sensitive
    app.run([app.curl("hello")], hooks, resume=first, fork_session=True)
    assert app.model.sink == ["hello"]
