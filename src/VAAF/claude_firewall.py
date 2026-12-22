"""Team-aware firewall for Claude Code.

Tracks every agent in a Claude Code session (the main agent and its helpers)
and the labels each one holds. Labels move:

  - to an agent that reads a sensitive file, or a file a sensitive agent wrote
    (with a tool, in search results, or attached to the prompt with @path),
  - to a file that a sensitive agent writes,
  - from a parent to the helper it starts,
  - from a helper back to its parent when it reports back,
  - from a sender to the recipients of SendMessage.

A sensitive agent may not use tools that can send data out (see
claude_policy.restriction_for_sensitive). The firewall only ever denies (or
asks); it never answers "allow", so Claude Code's own permission checks
still apply to everything it lets through.

Helper ids only arrive when the Agent tool returns, so while a helper runs
its parent may be unknown. Until then the helper is linked to every agent
that has an Agent call in flight in the same session: this can over-label,
but it never loses a label.

All state is in memory. Restarting VAAF forgets every label, so restart the
Claude Code session too.
"""

import posixpath
from copy import deepcopy
from dataclasses import dataclass, field
from threading import Lock

from .claude_policy import (
    COMMAND_TOOLS,
    SPAWN_TOOLS,
    is_sensitive_path,
    location_is_uncertain,
    mentioned_paths,
    normalize_path,
    read_paths,
    restriction_for_sensitive,
    search_result_paths,
    validate_claude_policy,
    write_paths,
)
from .models import SENSITIVE

MAIN = "main"


@dataclass(frozen=True)
class HookVerdict:
    decision: str  # "pass" (no output, normal flow), "deny" or "ask"
    reason: str = ""

    def response(self) -> dict | None:
        if self.decision == "pass":
            return None
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": self.decision,
                "permissionDecisionReason": self.reason,
            }
        }


PASS = HookVerdict("pass")


def _cwd(payload: dict) -> str | None:
    cwd = payload.get("cwd")
    return cwd if isinstance(cwd, str) and cwd.strip() else None


@dataclass
class TeamAgent:
    key: str
    agent_type: str | None = None
    labels: set[str] = field(default_factory=set)
    why: list[str] = field(default_factory=list)  # first reason per label, for explanations
    parents: set[str] = field(default_factory=set)
    parent_known: bool = False


@dataclass
class PendingSpawn:
    caller: str
    subagent_type: str | None


class ClaudeTeamFirewall:
    def __init__(self, policy: dict):
        if not validate_claude_policy(policy):
            raise ValueError("Invalid Claude Code policy")
        self._policy = deepcopy(policy)
        self._lock = Lock()
        self._agents: dict[str, TeamAgent] = {}
        self._file_labels: dict[str, set[str]] = {}
        self._pending: dict[str, dict[str, PendingSpawn]] = {}  # session -> tool_use_id -> spawn

    # ------------------------------------------------------------ public

    def handle(self, payload: dict) -> HookVerdict:
        """Process one hook event. Returns the verdict for PreToolUse, PASS otherwise."""
        if not isinstance(payload, dict) or not isinstance(payload.get("hook_event_name"), str):
            raise ValueError("Not a hook event")
        session = payload.get("session_id")
        if not isinstance(session, str) or not session:
            raise ValueError("Missing session_id")
        event = payload["hook_event_name"]

        with self._lock:
            key = self._agent_key(session, payload.get("agent_id"))
            agent = self._ensure(session, key, payload.get("agent_type"))

            if event == "PreToolUse":
                return self._pre_tool(session, agent, payload)
            if event in ("PostToolUse", "PostToolUseFailure"):
                self._post_tool(session, agent, payload, failed=event == "PostToolUseFailure")
            elif event == "UserPromptSubmit":
                self._label_reads(agent, mentioned_paths(payload.get("prompt")), _cwd(payload))
            elif event == "SubagentStop":
                self._report_back(agent)
            return PASS

    def labels(self, session_id: str, agent_id: str | None = None) -> set[str]:
        with self._lock:
            agent = self._agents.get(self._agent_key(session_id, agent_id))
            return set(agent.labels) if agent else set()

    def explain(self, session_id: str, agent_id: str | None = None) -> list[str]:
        with self._lock:
            agent = self._agents.get(self._agent_key(session_id, agent_id))
            return list(agent.why) if agent else []

    def parents(self, session_id: str, agent_id: str) -> set[str]:
        with self._lock:
            agent = self._agents.get(self._agent_key(session_id, agent_id))
            return set(agent.parents) if agent else set()

    # ------------------------------------------------------------ events

    def _pre_tool(self, session: str, agent: TeamAgent, payload: dict) -> HookVerdict:
        tool = payload.get("tool_name")
        tool_input = payload.get("tool_input")
        if not isinstance(tool, str) or not tool:
            raise ValueError("Missing tool_name")
        if not isinstance(tool_input, dict):
            tool_input = {}
        cwd = _cwd(payload)

        # 1. Would this call expose sensitive data? Label first, so a crash or a
        #    lost PostToolUse can never leave the agent unlabelled. Because the
        #    label applies before step 2, a single shell command that both reads a
        #    secret and sends it (cat .env | curl ...) is denied too.
        self._label_reads(agent, read_paths(tool, tool_input), cwd, by_name=self._by_name(tool, tool_input, cwd))

        # 2. Is the agent allowed to use this tool with its labels?
        if SENSITIVE in agent.labels:
            reason = restriction_for_sensitive(tool, tool_input, self._policy)
            if reason is not None:
                return self._block(f"{reason}; agent is sensitive because it {agent.why[0]}")

        # 3. Effects on other agents and files, only for calls that go ahead.
        if tool in SPAWN_TOOLS:
            tool_use_id = payload.get("tool_use_id")
            if isinstance(tool_use_id, str):
                subagent_type = tool_input.get("subagent_type")
                self._pending.setdefault(session, {})[tool_use_id] = PendingSpawn(
                    agent.key, subagent_type if isinstance(subagent_type, str) else None
                )
        elif tool == "SubagentHandback":
            self._report_back(agent)
        elif tool == "SendMessage":
            self._send_message(session, agent, tool_input)

        if agent.labels:
            for path in write_paths(tool, tool_input):
                self._file_labels.setdefault(normalize_path(path, cwd), set()).update(agent.labels)
        return PASS

    def _post_tool(self, session: str, agent: TeamAgent, payload: dict, failed: bool) -> None:
        tool = payload.get("tool_name")
        if tool not in SPAWN_TOOLS:
            tool_input = payload.get("tool_input")
            if isinstance(tool, str) and isinstance(tool_input, dict):
                cwd = _cwd(payload)
                paths = search_result_paths(tool, tool_input, payload.get("tool_response"))
                self._label_reads(agent, paths, cwd, by_name=self._by_name(tool, tool_input, cwd))
            return
        tool_use_id = payload.get("tool_use_id")
        spawn = self._pending.get(session, {}).pop(tool_use_id, None) if isinstance(tool_use_id, str) else None
        response = payload.get("tool_response")
        if failed or not isinstance(response, dict):
            return
        child_id = response.get("agentId")
        if not isinstance(child_id, str) or not child_id:
            return
        child = self._ensure(session, self._agent_key(session, child_id), spawn.subagent_type if spawn else None)
        # Now the real parent is known.
        child.parents = {agent.key}
        child.parent_known = True
        self._copy_labels(agent, child, "inherited from parent")
        # The Agent tool's result carries the helper's report to the parent.
        self._copy_labels(child, agent, "received a helper's report")

    # ------------------------------------------------------------ helpers

    def _agent_key(self, session: str, agent_id) -> str:
        name = agent_id if isinstance(agent_id, str) and agent_id else MAIN
        return f"{session}:{name}"

    def _ensure(self, session: str, key: str, agent_type) -> TeamAgent:
        agent = self._agents.get(key)
        if agent is None:
            agent = TeamAgent(key, agent_type if isinstance(agent_type, str) else None)
            self._agents[key] = agent
            if not key.endswith(f":{MAIN}"):
                self._link_new_helper(session, agent)
        elif agent.agent_type is None and isinstance(agent_type, str):
            agent.agent_type = agent_type
        return agent

    def _link_new_helper(self, session: str, child: TeamAgent) -> None:
        """Parent unknown yet: link to every agent with an Agent call in flight,
        preferring calls for the same agent type."""
        pending = list(self._pending.get(session, {}).values())
        same_type = [p for p in pending if p.subagent_type and p.subagent_type == child.agent_type]
        candidates = {p.caller for p in (same_type or pending)}
        if not candidates:
            candidates = {f"{session}:{MAIN}"}  # nothing in flight: assume the main agent
        child.parents = candidates
        for parent_key in candidates:
            parent = self._agents.get(parent_key)
            if parent is not None:
                self._copy_labels(parent, child, "inherited from parent")

    def _report_back(self, child: TeamAgent) -> None:
        for parent_key in child.parents:
            parent = self._agents.get(parent_key)
            if parent is not None:
                self._copy_labels(child, parent, "received a helper's report")

    def _send_message(self, session: str, sender: TeamAgent, tool_input: dict) -> None:
        if not sender.labels:
            return
        named = {
            tool_input[k] for k in ("to", "recipient", "teammate", "agent_id")
            if isinstance(tool_input.get(k), str)
        }
        in_session = [a for a in self._agents.values() if a.key.startswith(f"{session}:") and a is not sender]
        recipients = [
            a for a in in_session
            if a.key.split(":", 1)[1] in named or (a.agent_type is not None and a.agent_type in named)
        ]
        for recipient in recipients or in_session:  # unknown recipient: everyone
            self._copy_labels(sender, recipient, "received a message from a sensitive agent")

    def _by_name(self, tool: str, tool_input: dict, cwd: str | None) -> bool:
        """True when a shell path cannot be resolved, so only file names can be
        compared. This can over-label, but it never loses a label."""
        return tool in COMMAND_TOOLS and (cwd is None or location_is_uncertain(tool_input.get("command")))

    def _label_reads(self, agent: TeamAgent, paths: list[str], cwd: str | None, by_name: bool = False) -> None:
        """Label the agent if any of these paths is sensitive or was written by a sensitive agent."""
        names = set()
        if by_name:
            names = {posixpath.basename(p) for p, labels in self._file_labels.items() if SENSITIVE in labels}
        for path in paths:
            if is_sensitive_path(path, self._policy):
                self._add(agent, SENSITIVE, f"read {path}")
            elif (
                SENSITIVE in self._file_labels.get(normalize_path(path, cwd), set())
                or posixpath.basename(normalize_path(path)) in names
            ):
                self._add(agent, SENSITIVE, f"read {path} (written by a sensitive agent)")

    def _add(self, agent: TeamAgent, label: str, why: str) -> None:
        if label not in agent.labels:
            agent.labels.add(label)
            agent.why.append(why)

    def _copy_labels(self, source: TeamAgent, target: TeamAgent, why: str) -> None:
        for label in sorted(source.labels):
            self._add(target, label, why)

    def _block(self, reason: str) -> HookVerdict:
        return HookVerdict(self._policy["decision"], f"VAAF: {reason}")
