"""Team-aware firewall for Claude Code.

Tracks every agent in a Claude Code session (the main agent and its helpers)
and the labels each one holds. Labels move:

  - to an agent that reads a sensitive file, or a file a sensitive agent wrote
    (with a tool, in search results, or attached to the prompt with @path),
  - to an agent that reads a sensitive agent's transcript or output file,
  - to a file or task list that a sensitive agent writes, and on to its readers,
  - from a parent to the helper it starts,
  - from a helper back to its parent, and to anyone who messaged it, when it finishes,
  - from a sender to the recipients of SendMessage,
  - from a session to a copy ("fork") of it.

By default an agent is not allowed to open a sensitive file at all, so it never
becomes sensitive and can go on working (policy key "sensitive_read"). For the same
reason, lines from sensitive files are taken out of search results before the agent
sees them. Labels cover the secrets that get in anyway: through a result that cannot
be cleaned, a file attached to the prompt, or a read that a person approved.

With the policy key "propagation" set to false, labels stay on the agent that read
the secret and none of the moves above happen. That is what checking each agent
alone would do. It is less safe, and exists to measure what team tracking adds.

No agent may change VAAF's own setup, such as Claude Code's settings with the hooks,
without asking the user (claude_setup.py). Where Claude Code would not ask, it is refused.

A sensitive agent may not use tools that can send data out (see
claude_policy.restriction_for_sensitive). The firewall only ever denies (or
asks); it never answers "allow", so Claude Code's own permission checks
still apply to everything it lets through.

Helper ids only arrive when the Agent tool returns, so while a helper runs
its parent may be unknown. Until then the helper is linked to every agent
that could have started it: this can over-label, but it never loses a label.

verification/model_check.py checks these rules against every order of events
for a small team; docs/verification.md says what that does and does not cover.

With a state file, every change is saved before the answer goes out, and labels
survive a restart (claude_state.py). Without one, state is only in memory, and
restarting VAAF means restarting the Claude Code session too. While the state
cannot be read or saved, no agent may use a tool that can send data out.
"""

import posixpath
import re
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

from .claude_policy import (
    COMMAND_TOOLS,
    COPIED_FROM,
    INDIRECT_SPAWN_TOOLS,
    SPAWN_TOOLS,
    TASK_READ_TOOLS,
    TASK_WRITE_TOOLS,
    UNCHECKED_FOLDERS,
    is_sensitive_path,
    location_is_uncertain,
    mentioned_paths,
    normalize_path,
    read_paths,
    restriction_for_sensitive,
    saved_output_paths,
    search_result_paths,
    searches,
    texts,
    validate_claude_policy,
    without_secret_lines,
    write_paths,
)
from .claude_setup import threatens_setup
from .claude_state import (
    FileLabels,
    OpenCall,
    PendingSpawn,
    StateStore,
    StoreError,
    TeamAgent,
    encode,
    row_key,
)
from .models import SENSITIVE

MAIN = "main"
# Permission modes of Claude Code in which "ask" always reaches the user. With bypassPermissions,
# Claude Code 2.1.354 ignores it for files in .claude and goes ahead.
ASKING_MODES = ("default", "acceptEdits", "plan")


@dataclass(frozen=True)
class HookVerdict:
    decision: str  # "pass" (no output, normal flow), "deny", "ask", or "redact" (after a tool ran)
    reason: str = ""
    output: dict | None = None  # for "redact": what the agent sees instead of the tool's response

    def response(self) -> dict | None:
        if self.decision == "pass":
            return None
        if self.decision == "redact":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "updatedToolOutput": self.output,
                    "additionalContext": self.reason,
                }
            }
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": self.decision,
                "permissionDecisionReason": self.reason,
            }
        }


PASS = HookVerdict("pass")


def _left_out_note(left_out: dict[str, int]) -> str:
    files = ", ".join(f"{name} ({count} line{'s' if count > 1 else ''})" for name, count in left_out.items())
    return (f"VAAF left these files out of the search result, because they hold secrets: {files}. The rest of the "
            "result is complete. You can keep working; do not look for another way to read them.")


def _cwd(payload: dict) -> str | None:
    cwd = payload.get("cwd")
    return cwd if isinstance(cwd, str) and cwd.strip() else None


class ClaudeTeamFirewall:
    def __init__(self, policy: dict, state_path: Path | None = None):
        """Raises StoreBusy if another VAAF uses the state file. An unreadable file does
        not raise: the firewall starts, and denies everything that can send data out."""
        if not validate_claude_policy(policy):
            raise ValueError("Invalid Claude Code policy")
        self._policy = deepcopy(policy)
        self._lock = Lock()
        self._agents: dict[str, TeamAgent] = {}
        self._file_labels: dict[str, set[str]] = {}
        self._pending: dict[str, dict[str, PendingSpawn]] = {}  # session -> tool_use_id -> spawn
        self._open_calls: dict[str, dict[str, OpenCall]] = {}   # session -> tool_use_id -> call
        # session -> the sessions that were sensitive when it was first seen, so it can be a copy
        # of them. None once that was checked. Not saved: after a restart, all are checked again.
        self._possible_originals: dict[str, set[str] | None] = {}
        self._own_files: set[str] = set()  # files that no agent may change without asking
        self._store: StateStore | None = None
        self._unsaved_files: set[str] = set()
        self.state_problem: str | None = None  # why the saved state could not be used
        if state_path is not None:
            self.protect(state_path, Path(f"{state_path}-journal"))
            self._load(state_path)
        package = Path(__file__).resolve().parent
        if {"site-packages", "dist-packages"} & set(package.parts):  # not when someone works on VAAF itself
            self.protect(package)

    def protect(self, *paths: Path) -> None:
        """Files or folders of VAAF that no agent may change without asking the user."""
        self._own_files |= {normalize_path(str(path.absolute())) for path in paths}

    def close(self) -> None:
        with self._lock:
            if self._store is not None:
                self._store.close()

    # ------------------------------------------------------------ public

    def handle(self, payload: dict) -> HookVerdict:
        """Process one hook event. PreToolUse can be denied, and the result of a search
        can be redacted (PostToolUse). Everything else is PASS."""
        if not isinstance(payload, dict) or not isinstance(payload.get("hook_event_name"), str):
            raise ValueError("Not a hook event")
        session = payload.get("session_id")
        if not isinstance(session, str) or not session:
            raise ValueError("Missing session_id")
        event = payload["hook_event_name"]

        with self._lock:
            self._possible_originals.setdefault(session, self._sensitive_sessions() - {session})
            key = self._agent_key(session, payload.get("agent_id"))
            agent = self._ensure(session, key, payload.get("agent_type"))
            if COPIED_FROM in payload and self._possible_originals[session] is not None:
                self._possible_originals[session] = None
                self._copy_session(payload[COPIED_FROM], session)
            verdict = PASS
            if event == "PreToolUse":
                verdict = self._pre_tool(session, agent, payload)
                self._remember_call(session, agent, payload, verdict)
            elif event in ("PostToolUse", "PostToolUseFailure"):
                verdict = self._post_tool(session, agent, payload, failed=event == "PostToolUseFailure")
            elif event == "UserPromptSubmit":
                self._forget_calls(session, agent)
                self._label_reads(agent, mentioned_paths(payload.get("prompt")), _cwd(payload))
            elif event == "SubagentStop":
                self._forget_calls(session, agent)
                self._report_back(agent)
            if not self._save(session) and event == "PreToolUse":
                verdict = self._without_state(session, agent, payload, verdict)
            return verdict

    def matters(self, path: str) -> bool:
        """Would using this file (a full path) have consequences for an agent?"""
        if is_sensitive_path(path, self._policy):
            return True
        with self._lock:
            return SENSITIVE in self._file_labels.get(normalize_path(path), set())

    def looks_secret_by_name_only(self, word: str) -> bool:
        """Is a vague name such as *secret* the only reason to take this for a secret file?"""
        return is_sensitive_path(word, self._policy) and not is_sensitive_path(word, self._policy, names=False)

    def possible_originals(self, session: str) -> list[str] | None:
        """Sensitive sessions that this one could be a copy of. None if that is settled."""
        with self._lock:
            possible = self._possible_originals.get(session, self._sensitive_sessions() - {session})
            return None if possible is None else sorted(possible) if self._propagates() else []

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
        verdict = self._judge(session, agent, payload)
        tool_input = payload.get("tool_input")
        if verdict.decision != "pass" or not isinstance(tool_input, dict):
            return verdict
        threatened = threatens_setup(payload["tool_name"], tool_input, _cwd(payload), payload.get("transcript_path"), self._own_files)
        if threatened is None:
            return verdict
        reason = (f"VAAF: this could change {threatened}, and switch VAAF's protection off. Only the user can "
                  "decide that. If it is not needed for the task, continue without it.")
        if payload.get("permission_mode") in ASKING_MODES:
            return HookVerdict("ask", reason)
        return HookVerdict("deny", f"{reason} Otherwise, tell the user what to change; they can do it themselves.")

    def _judge(self, session: str, agent: TeamAgent, payload: dict) -> HookVerdict:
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
        was_sensitive = SENSITIVE in agent.labels
        self._label_inputs(session, agent, tool, tool_input, read_paths(tool, tool_input), cwd)

        # 2. Is the agent allowed to use this tool with its labels?
        if SENSITIVE in agent.labels:
            reason = restriction_for_sensitive(tool, tool_input, self._policy)
            if reason is not None:
                if not was_sensitive:  # this call itself is the reason, and it does not run
                    return self._block(f"{reason}, and this call would have {agent.why[0]}. It was not run")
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
                self._label_file(self._task_list(session), agent)
            for path in write_paths(tool, tool_input):
                self._label_file(normalize_path(path, cwd), agent)
        return PASS

    def _post_tool(self, session: str, agent: TeamAgent, payload: dict, failed: bool) -> HookVerdict:
        tool = payload.get("tool_name")
        if isinstance(payload.get("tool_use_id"), str):
            self._open_calls.get(session, {}).pop(payload["tool_use_id"], None)
        if tool not in SPAWN_TOOLS:
            tool_input = payload.get("tool_input")
            verdict = PASS
            if isinstance(tool, str) and isinstance(tool_input, dict):
                response = payload.get("error") if failed else payload.get("tool_response")
                saved = saved_output_paths(response) if searches(tool, tool_input) else []
                # Without labels on files, nobody would notice when the saved output is read.
                can_clean = not failed and (not saved or self._propagates())
                if can_clean and self._policy.get("sensitive_read", "track") != "track":
                    cleaned = without_secret_lines(tool, tool_input, response, self._policy)
                    if cleaned is not None:
                        response, left_out = cleaned
                        verdict = HookVerdict("redact", _left_out_note(left_out), response)
                # Check what was read again: a sensitive agent may have written it
                # after PreToolUse approved the read and before the read ran.
                if self._propagates():
                    # The rest of a long result, or the result of a background command, is only
                    # in a file. What is in there is not known, so reading it has consequences.
                    for path in saved:
                        self._mark_file(normalize_path(path), {SENSITIVE})
                paths = read_paths(tool, tool_input) + search_result_paths(tool, tool_input, response)
                self._label_inputs(session, agent, tool, tool_input, paths, _cwd(payload))
            return verdict
        tool_use_id = payload.get("tool_use_id")
        spawn = self._pending.get(session, {}).pop(tool_use_id, None) if isinstance(tool_use_id, str) else None
        response = payload.get("tool_response")
        if failed or not isinstance(response, dict):
            return PASS
        child_id = response.get("agentId")
        if not isinstance(child_id, str) or not child_id:
            return PASS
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
        return PASS

    # ------------------------------------------------------------ saved state

    def _load(self, path: Path) -> None:
        store = None
        try:
            store = StateStore(path)
            agents = {key: agent for (key,), agent in store.load("agents").items()}
            files = {name: row.labels for (name,), row in store.load("files").items()}
            pending, calls = {}, {}
            for table, target in (("spawns", pending), ("calls", calls)):
                for (session, tool_use_id), row in store.load(table).items():
                    target.setdefault(session, {})[tool_use_id] = row
            if any(key != agent.key for key, agent in agents.items()):
                raise StoreError("agents are stored under the wrong key")
        except (StoreError, ValueError) as error:  # ValueError: a key with the wrong number of parts
            if store is not None:
                store.close()
            self.state_problem = f"{path}: {error}"
            return
        self._agents, self._file_labels, self._pending, self._open_calls = agents, files, pending, calls
        self._store = store
        self._assume_the_worst()
        self._save_agents(list(agents.values()))

    def _assume_the_worst(self) -> None:
        """Results that arrived while VAAF was down were not seen. Label every agent that
        may have learned a secret in the meantime. The calls stay open: they may still be
        running, and VAAF may be down again when they finish."""
        for session, calls in self._open_calls.items():
            for call in calls.values():
                agent = self._agents.get(call.agent)
                if agent is None:
                    continue
                if call.could_reveal:
                    self._add(agent, SENSITIVE, f"was using {call.tool} on data that could hold a secret "
                                                "while VAAF was restarted")
                self._label_reads(agent, call.paths, call.cwd, by_name=call.tool in COMMAND_TOOLS)
                self._label_task_list_read(session, agent, call.tool)
        before = None
        while before != (before := sum(len(a.labels) for a in self._agents.values())):
            for agent in list(self._agents.values()):  # a helper may have finished, and so on upwards
                self._report_back(agent)
        # Which sessions are copies has to be found out again, and any of these can be the original.
        sensitive = self._sensitive_sessions()
        self._possible_originals = {s: sensitive - {s} for s in {self._session_of(a) for a in self._agents.values()}}

    def _remember_call(self, session: str, agent: TeamAgent, payload: dict, verdict: HookVerdict) -> None:
        tool, tool_use_id = payload["tool_name"], payload.get("tool_use_id")
        tool_input = payload.get("tool_input")
        if verdict.decision == "deny" or not isinstance(tool_use_id, str) or not isinstance(tool_input, dict):
            return
        paths = read_paths(tool, tool_input)
        could_reveal = searches(tool, tool_input) or (
            verdict.decision == "ask" and any(is_sensitive_path(path, self._policy) for path in paths))
        if SENSITIVE not in agent.labels and (paths or could_reveal or tool in TASK_READ_TOOLS):
            self._open_calls.setdefault(session, {})[tool_use_id] = OpenCall(
                agent.key, tool, paths, _cwd(payload), could_reveal)

    def _forget_calls(self, session: str, agent: TeamAgent) -> None:
        """The agent's turn is over, so calls without a result were refused by someone."""
        calls = self._open_calls.get(session, {})
        for tool_use_id in [i for i, call in calls.items() if call.agent == agent.key]:
            del calls[tool_use_id]

    def _agent_rows(self, agents: list[TeamAgent]) -> dict:
        return {("agents", row_key(a.key)): encode(a) for a in agents}

    def _save_agents(self, agents: list[TeamAgent]) -> None:
        try:
            self._store.save(self._agent_rows(agents))
        except StoreError:
            pass  # the labels are in memory, and would be worked out again after another restart

    def _save(self, session: str) -> bool:
        """Write what this event changed. False if the state on disk is not up to date."""
        if self.state_problem is not None:
            return False
        if self._store is None:
            return True  # in memory only
        rows = self._agent_rows([a for a in self._agents.values() if a.key.startswith(f"{session}:")])
        for name in self._unsaved_files:
            rows["files", row_key(name)] = encode(FileLabels(self._file_labels[name]))
        for table, items in (("spawns", self._pending), ("calls", self._open_calls)):
            rows.update({(table, key): None for key in self._store.saved_keys(table, session)})
            rows.update({(table, row_key(session, i)): encode(item) for i, item in items.get(session, {}).items()})
        try:
            self._store.save(rows)
        except StoreError:
            return False  # tried again with the next event
        self._unsaved_files.clear()
        return True

    def _without_state(self, session: str, agent: TeamAgent, payload: dict, verdict: HookVerdict) -> HookVerdict:
        """The saved state is missing or out of date: treat the agent as sensitive."""
        tool, tool_input = payload["tool_name"], payload.get("tool_input")
        if not isinstance(tool_input, dict):
            tool_input = {}
        reason = restriction_for_sensitive(tool, tool_input, self._policy)
        if reason is None and tool == "SendMessage" and not any(self._recipients(session, agent, tool_input)):
            reason = "the recipient may be outside this session"
        if verdict.decision == "deny" or reason is None:
            return verdict
        problem = "read" if self.state_problem is not None else "save"
        return HookVerdict("deny", f"VAAF: {reason}, and VAAF cannot {problem} its record of which agents have seen "
                                   "a secret. Trying again will not help; continue with local work and tell the user "
                                   "to look at the output of `vaaf serve`.")

    # ------------------------------------------------------------ keeping secrets out

    def _refuse_secret(self, tool: str, tool_input: dict) -> HookVerdict | None:
        mode = self._policy.get("sensitive_read", "track")
        if mode == "track":
            return None
        path = next((p for p in read_paths(tool, tool_input) if is_sensitive_path(p, self._policy)), None)
        if path is None:
            if unchecked := texts(tool_input.get(UNCHECKED_FOLDERS)):
                return HookVerdict("deny", f"VAAF: {unchecked[0]} has too many files to check for secrets, so this was "
                                           "not run. Name the files or smaller folders that you need.")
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

    @staticmethod
    def _session_of(agent: TeamAgent) -> str:
        return agent.key.rpartition(":")[0]

    def _sensitive_sessions(self) -> set[str]:
        return {self._session_of(agent) for agent in self._agents.values() if SENSITIVE in agent.labels}

    def _copy_session(self, originals: list[str] | None, session: str) -> None:
        """This session is a copy of these, so its agents know what theirs knew."""
        if not self._propagates():
            return
        if not isinstance(originals, list):
            main = self._ensure(session, self._agent_key(session, None), None)
            self._add(main, SENSITIVE, "may be a copy of a session that has seen a secret (VAAF could not read its transcript)")
            return
        for original in originals:
            for agent in [a for a in self._agents.values() if self._session_of(a) == original and a.labels]:
                key = self._agent_key(session, agent.key.rpartition(":")[2])
                copy = self._agents.setdefault(key, TeamAgent(key, agent.agent_type, names=set(agent.names), parent_known=True))
                self._copy_labels(agent, copy, "is a copy of an agent that has seen a secret")
            if labels := self._file_labels.get(self._task_list(original)):
                self._mark_file(self._task_list(session), labels)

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
        agents, spawns = self._recipients(session, sender, tool_input)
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

    def _recipients(self, session: str, sender: TeamAgent, tool_input: dict) -> tuple[list, list]:
        named = {
            tool_input[k] for k in ("to", "recipient", "teammate", "agent_id")
            if isinstance(tool_input.get(k), str)
        }
        agents = [
            a for a in self._in_session(session, sender)
            if a.key.removeprefix(f"{session}:") in named or a.names & named
        ]
        return agents, [p for p in self._pending.get(session, {}).values() if p.name in named]

    def _label_file(self, name: str, agent: TeamAgent) -> None:
        self._mark_file(name, agent.labels)

    def _mark_file(self, name: str, new: set[str]) -> None:
        labels = self._file_labels.setdefault(name, set())
        if not new <= labels:
            labels |= new
            if self._store is not None:
                self._unsaved_files.add(name)

    def _label_inputs(self, session: str, agent: TeamAgent, tool: str, tool_input: dict,
                      paths: list[str], cwd: str | None) -> None:
        self._label_reads(agent, paths, cwd, by_name=self._by_name(tool, tool_input, cwd))
        if unchecked := texts(tool_input.get(UNCHECKED_FOLDERS)):
            self._add(agent, SENSITIVE, f"used all of {unchecked[0]}, which has too many files to check")
        self._label_task_list_read(session, agent, tool)

    def _label_task_list_read(self, session: str, agent: TeamAgent, tool: str) -> None:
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
                self._add(agent, SENSITIVE, f"read {path} (written by a sensitive agent, or saved by a search)")
            else:
                self._label_transcript_read(agent, posixpath.basename(normalize_path(path)))

    def _label_transcript_read(self, agent: TeamAgent, file_name: str) -> None:
        """Claude Code keeps each agent's transcript in a file named after its id
        (`tasks/<agent id>.output`, `agent-<agent id>.jsonl`, `<session id>.jsonl`)."""
        for other in self._agents.values():
            session, _, name = other.key.rpartition(":")
            owner = session if name == MAIN else name
            whole_id = rf"(?<![0-9a-z]){re.escape(owner.lower())}(?![0-9a-z])"
            if other.labels and other is not agent and re.search(whole_id, file_name):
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
