"""VAAF for apps built with the Claude Agent SDK for Python.

    from claude_agent_sdk import ClaudeAgentOptions, query
    from VAAF.agent_sdk import create_firewall, vaaf_hooks

    firewall = create_firewall()  # one for the whole app
    options = ClaudeAgentOptions(hooks=vaaf_hooks(firewall))

The SDK calls these hooks inside the app, so no VAAF server is needed. The events are the
ones that Claude Code sends to the server, and all decisions are made by the same code.

This module only hands events over. VAAF does not depend on the SDK: it is needed when
vaaf_hooks is called, and an app that does so has it already.
"""

import json
from pathlib import Path
from typing import Any

import anyio.to_thread

from .claude_events import handle_event
from .claude_firewall import ClaudeTeamFirewall
from .claude_hooks import HookLog
from .claude_settings import BLOCK_ON_FAILURE, ENFORCE_EVENTS
from .cli import shipped_policy

# The first version in which a hook that fails can block (HookMatcher.on_failure).
MINIMUM_SDK = "0.2.177"
# Seconds. More than for the server, because the hook also waits while the app is busy.
TIMEOUT = 30


def create_firewall(policy: Path | str | None = None, state: Path | str | None = None) -> ClaudeTeamFirewall:
    """The firewall that all sessions of an app share. Without a policy file, the rules are
    the shipped ones. Without a state file, labels are lost when the app ends, so do not
    resume sessions from an earlier run then. Raises StoreBusy if another VAAF uses the file."""
    rules = json.loads(Path(policy).read_text(encoding="utf-8-sig")) if policy is not None else shipped_policy()
    firewall = ClaudeTeamFirewall(rules, Path(state) if state is not None else None)
    if policy is not None:
        firewall.protect(Path(policy))
    return firewall


def hook_callback(firewall: ClaudeTeamFirewall, log: HookLog | None = None):
    """The function that the SDK calls for each event."""

    async def vaaf(event: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        # In a thread, because looking up files can take a moment. An error is passed on:
        # the SDK then blocks the call (on_failure). Never answer {} for an event that was
        # not understood.
        verdict = await anyio.to_thread.run_sync(handle_event, event, firewall, log, "agent_sdk")
        return verdict.response() or {}

    return vaaf


def vaaf_hooks(firewall: ClaudeTeamFirewall, log: HookLog | None = None) -> dict[str, list]:
    """For ClaudeAgentOptions(hooks=...). To use hooks of your own as well, add them to the
    lists; they cannot overrule a denial."""
    if not isinstance(firewall, ClaudeTeamFirewall):
        raise TypeError("vaaf_hooks needs a firewall from create_firewall()")
    try:
        from claude_agent_sdk import HookMatcher
    except ImportError as error:
        raise ImportError(f'VAAF needs the Claude Agent SDK here: pip install "claude-agent-sdk>={MINIMUM_SDK}"') from error
    if log is not None:
        firewall.protect(Path(log.path))
    callback, hooks = hook_callback(firewall, log), {}
    for event in ENFORCE_EVENTS:
        # Nothing may get past VAAF because it failed. By default, the SDK would let it.
        options = {"on_failure": "block"} if event in BLOCK_ON_FAILURE else {}
        try:
            hooks[event] = [HookMatcher(hooks=[callback], timeout=TIMEOUT, **options)]
        except TypeError as error:
            raise ImportError(f"VAAF needs claude-agent-sdk {MINIMUM_SDK} or later: with older versions, "
                              "a call goes ahead when a hook fails") from error
    return hooks
