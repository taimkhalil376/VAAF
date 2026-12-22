"""Team-aware firewall for Claude Code.

Tracks every agent in a Claude Code session (the main agent and its helpers)
and the labels each one holds. Labels move:

  - to an agent that reads a sensitive file, or a file a sensitive agent wrote
    (with a tool, in search results, or attached to the prompt with @path),
  - to an agent that reads a sensitive agent's transcript or output file,
  - to a file or task list that a sensitive agent writes, and on to its readers,
  - from a parent to the helper it starts,
  - from a helper back to its parent, and to anyone who messaged it, when it finishes,
  - from a sender to the recipients of SendMessage.

By default an agent is not allowed to open a sensitive file at all, so it never
becomes sensitive and can go on working (policy key "sensitive_read"). Labels
cover the secrets that get in anyway: through search results, a file attached to
the prompt, or a read that a person approved.

With the policy key "propagation" set to false, labels stay on the agent that read
the secret and none of the moves above happen. That is what checking each agent
alone would do. It is less safe, and exists to measure what team tracking adds.

A sensitive agent may not use tools that can send data out (see
claude_policy.restriction_for_sensitive). The firewall only ever denies (or
asks); it never answers "allow", so Claude Code's own permission checks
still apply to everything it lets through.

Helper ids only arrive when the Agent tool returns, so while a helper runs
its parent may be unknown. Until then the helper is linked to every agent
that could have started it: this can over-label, but it never loses a label.

verification/model_check.py checks these rules against every order of events
for a small team; docs/verification.md says what that does and does not cover.

All state is in memory. Restarting VAAF forgets every label, so restart the
Claude Code session too.
"""

import posixpath
from copy import deepcopy
from dataclasses import dataclass, field
from threading import Lock

from .claude_policy import (
    COMMAND_TOOLS,
    INDIRECT_SPAWN_TOOLS,
    SPAWN_TOOLS,
    TASK_READ_TOOLS,
    TASK_WRITE_TOOLS,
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
    names: set[str] = field(default_factory=set)      # names it may be addressed by
    listeners: set[str] = field(default_factory=set)  # agents that messaged it: they get its answer


@dataclass
class PendingSpawn:
    """A call that may start a helper. Messages can reach the helper by name before
    its first event, so what they carry is kept here until it appears."""

    caller: str
    subagent_type: str | None  # None: unknown, so it could be any helper
    name: str | None = None
    labels: set[str] = field(default_factory=set)
    listeners: set[str] = field(default_factory=set)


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

        # 0. Keep the secret out, rather than stopping the agent afterwards. A refused
        #    call exposes nothing, so it adds no label.
        refusal = self._refuse_secret(tool, tool_input)
        if refusal is not None:
            return refusal

        # 1. Would this call expose sensitive data? Label first, so a crash or a
        #    lost PostToolUse can never leave the agent unlabelled. Because the
        #    label applies before step 2, a single shell command that both reads a
        #    secret and sends it (cat .env | curl ...) is denied too.
        self._label_inputs(session, agent, tool, tool_input, read_paths(tool, tool_input), cwd)

        # 2. Is the agent allowed to use this tool with its labels?
        if SENSITIVE in agent.labels:
            reason = restriction_for_sensitive(tool, tool_input, self._policy)
            if reason is not None:
                return self._block(f"{reason}; agent is sensitive because it {agent.why[0]}")

        # 3. Effects on other agents and files, only for calls that go ahead.
        if tool in SPAWN_TOOLS or tool in INDIRECT_SPAWN_TOOLS:
            tool_use_id = payload.get("tool_use_id")
            if isinstance(tool_use_id, str):
                subagent_type = tool_input.get("subagent_type") if tool in SPAWN_TOOLS else None
                name = tool_input.get("name") if tool in SPAWN_TOOLS else None
                self._pending.setdefault(session, {})[tool_use_id] = PendingSpawn(
                    agent.key,
                    subagent_type if isinstance(subagent_type, str) else None,
                    name if isinstance(name, str) else None,
                )
        elif tool == "SubagentHandback":
            self._report_back(agent)
        elif tool == "SendMessage" and not self._send_message(session, agent, tool_input):
            return self._block("SendMessage to a recipient outside this session, which VAAF cannot follow; "
                               f"agent is sensitive because it {agent.why[0]}")

        if agent.labels and self._propagates():
            if tool in TASK_WRITE_TOOLS:
                self._file_labels.setdefault(self._task_list(session), set()).update(agent.labels)
            for path in write_paths(tool, tool_input):
                self._file_labels.setdefault(normalize_path(path, cwd), set()).update(agent.labels)
        return PASS

    def _post_tool(self, session: str, agent: TeamAgent, payload: dict, failed: bool) -> None:
        tool = payload.get("tool_name")
        if tool not in SPAWN_TOOLS:
            tool_input = payload.get("tool_input")
            if isinstance(tool, str) and isinstance(tool_input, dict):
                # Check what was read again: a sensitive agent may have written it
                # after PreToolUse approved the read and before the read ran.
                paths = read_paths(tool, tool_input) + search_result_paths(
                    tool, tool_input, payload.get("tool_response"))
                self._label_inputs(session, agent, tool, tool_input, paths, _cwd(payload))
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
        if spawn:
            child.names = {spawn.name} if spawn.name else set()
            self._take_over(spawn, child)
        self._copy_labels(agent, child, "inherited from parent")
        # The Agent tool's result carries the helper's report to the parent.
        self._copy_labels(child, agent, "received a helper's report")

    def _refuse_secret(self, tool: str, tool_input: dict) -> HookVerdict | None:
        mode = self._policy.get("sensitive_read", "track")
        if mode == "track":
            return None
        path = next((p for p in read_paths(tool, tool_input) if is_sensitive_path(p, self._policy)), None)
        if path is None:
            return None
        # Only a plain read can be approved: a shell command could also send the secret
        # on. If the read goes ahead, its PostToolUse labels the agent.
        if mode == "ask" and tool not in COMMAND_TOOLS:
            return HookVerdict("ask", f"VAAF: {path} holds secrets. If you allow this, the agent can no longer "
                                      "use tools that can send data out.")
        advice = "If the value itself is needed, " + (
            "open the file with the Read tool so the user can decide." if mode == "ask" else "ask the user.")
        return HookVerdict("deny", f"VAAF: {path} holds secrets, so this was not run. You can keep working: use the "
                                   f"names of the settings, not their values, and do not look for another way in. {advice}")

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
        """Parent unknown yet: link to every agent with a call in flight that could have
        started this helper. A call that gave another agent type could not have."""
        pending = list(self._pending.get(session, {}).values())
        possible = [p for p in pending if p.subagent_type in (None, child.agent_type)] or pending
        candidates = {p.caller for p in possible}
        if not candidates:  # nothing in flight: it could be anyone's
            candidates = {f"{session}:{MAIN}"} | {a.key for a in self._in_session(session, child)}
        child.parents = candidates
        for spawn in possible:
            if spawn.name:
                child.names.add(spawn.name)
            self._take_over(spawn, child)
        for parent_key in candidates:
            parent = self._agents.get(parent_key)
            if parent is not None:
                self._copy_labels(parent, child, "inherited from parent")

    def _take_over(self, spawn: PendingSpawn, child: TeamAgent) -> None:
        for label in sorted(spawn.labels):
            self._add(child, label, "received a message from a sensitive agent")
        child.listeners |= spawn.listeners

    def _report_back(self, child: TeamAgent) -> None:
        for key in child.parents | child.listeners:
            receiver = self._agents.get(key)
            if receiver is not None:
                self._copy_labels(child, receiver, "received a helper's report")

    def _in_session(self, session: str, other_than: TeamAgent) -> list[TeamAgent]:
        return [a for a in self._agents.values() if a.key.startswith(f"{session}:") and a is not other_than]

    def _task_list(self, session: str) -> str:
        return f"task list of {session}"

    def _send_message(self, session: str, sender: TeamAgent, tool_input: dict) -> bool:
        """Pass the sender's labels on. Returns False if a sensitive agent addresses
        someone VAAF does not know: that can be a session on another machine."""
        named = {
            tool_input[k] for k in ("to", "recipient", "teammate", "agent_id")
            if isinstance(tool_input.get(k), str)
        }
        agents = [
            a for a in self._in_session(session, sender)
            if a.key.removeprefix(f"{session}:") in named or a.names & named
        ]
        spawns = [p for p in self._pending.get(session, {}).values() if p.name in named]
        if sender.labels and not agents and not spawns:
            return False
        for recipient in agents:
            self._copy_labels(sender, recipient, "received a message from a sensitive agent")
            recipient.listeners.add(sender.key)
        for spawn in spawns:
            if self._propagates():
                spawn.labels |= sender.labels
            spawn.listeners.add(sender.key)
        return True

    def _label_inputs(self, session: str, agent: TeamAgent, tool: str, tool_input: dict,
                      paths: list[str], cwd: str | None) -> None:
        self._label_reads(agent, paths, cwd, by_name=self._by_name(tool, tool_input, cwd))
        if tool in TASK_READ_TOOLS and SENSITIVE in self._file_labels.get(self._task_list(session), set()):
            self._add(agent, SENSITIVE, "read the task list (written by a sensitive agent)")

    def _by_name(self, tool: str, tool_input: dict, cwd: str | None) -> bool:
        """True when a shell path cannot be resolved, so only file names can be
        compared. This can over-label, but it never loses a label."""
        return tool in COMMAND_TOOLS and (cwd is None or location_is_uncertain(tool_input.get("command")))

    def _label_reads(self, agent: TeamAgent, paths: list[str], cwd: str | None, by_name: bool = False) -> None:
        """Label the agent if any of these paths is sensitive, was written by a sensitive
        agent, or is a sensitive agent's transcript."""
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
            else:
                self._label_transcript_read(agent, posixpath.basename(normalize_path(path)))

    def _label_transcript_read(self, agent: TeamAgent, file_name: str) -> None:
        """Claude Code keeps each agent's transcript in a file named after its id
        (`tasks/<agent id>.output`, `agent-<agent id>.jsonl`, `<session id>.jsonl`)."""
        for other in self._agents.values():
            session, _, name = other.key.rpartition(":")
            owner = session if name == MAIN else name
            if other.labels and other is not agent and owner.lower() in file_name:
                self._copy_labels(other, agent, "read a sensitive agent's transcript")

    def _add(self, agent: TeamAgent, label: str, why: str) -> None:
        if label not in agent.labels:
            agent.labels.add(label)
            agent.why.append(why)

    def _propagates(self) -> bool:
        return self._policy.get("propagation", True)

    def _copy_labels(self, source: TeamAgent, target: TeamAgent, why: str) -> None:
        if not self._propagates():
            return
        for label in sorted(source.labels):
            self._add(target, label, why)

    def _block(self, reason: str) -> HookVerdict:
        return HookVerdict(self._policy["decision"],
                           f"VAAF: {reason}. Trying again another way will not help; "
                           "continue with local work or ask the user to do this step.")
