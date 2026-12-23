"""A second opinion on the team firewall: every short sequence of events, compared with
the reference model.

    python -m verification.sequences                       # 3 agents, 6 events
    python -m verification.sequences --events 7 --agents 3

For each sequence, the real ClaudeTeamFirewall gets the hook events that Claude Code
would send, and verification/reference.py says who can know the secret. If the firewall
lets such an agent send data out, the shortest sequence that shows it is printed.

model_check.py looks at finer steps and at sequences of any length, but it contains its
own idea of who knows the secret. This checker is simpler, combines all channels between
agents, and takes that answer from somewhere else, so the two are unlikely to share a
mistake. Agents that are blocked without need are counted; that is not a failure.
"""

import argparse
import sys
import time
from collections.abc import Iterator
from typing import NamedTuple

from src.VAAF.claude_firewall import ClaudeTeamFirewall

from .model_check import canonical, restore, shipped_policy, snapshot
from .reference import SECRET, Flow, explain, sensitive

SESSION = "session-1"
MAIN = "main"
FILE, TASKS = "the shared file", "the task list"
FILE_PATH = "/w/notes.txt"


class Helper(NamedTuple):
    name: str
    parent: str
    running: bool = True
    background: bool = False
    returned: bool = False     # the call that started it has returned
    wakers: tuple = ()         # who gets its next answer, besides the parent


class Step(NamedTuple):
    text: str
    events: list[dict]         # sent to the firewall, until one is denied
    flows: list[Flow]          # what really happens if none is denied
    helpers: tuple             # and the helpers after that


class Situation(NamedTuple):
    """Sequences that end the same way for the firewall and for the reference model."""

    data: bytes                # the firewall
    helpers: tuple
    history: list[Flow]        # of one of the sequences
    texts: list[str]
    sequences: int


class Attack(NamedTuple):
    agent: str
    texts: list[str]
    how: list[Flow]


class Result(NamedTuple):
    sequences: int             # of every length up to the limit
    situations: int
    attack: Attack | None
    innocent: int              # (situation, running agent) pairs in which the agent cannot know the secret
    overblocked: int           # ... and is blocked


# ------------------------------------------------------------ hook events

def event(agent: str, name: str, **extra) -> dict:
    result = {"hook_event_name": name, "session_id": SESSION, "cwd": "/w", **extra}
    if agent != MAIN:
        result |= {"agent_id": agent, "agent_type": "general-purpose"}
    return result


def before(agent: str, tool: str, tool_input: dict, **extra) -> dict:
    return event(agent, "PreToolUse", tool_name=tool, tool_input=tool_input, **extra)


def after(agent: str, tool: str, tool_input: dict, response: dict | None = None, **extra) -> dict:
    return event(agent, "PostToolUse", tool_name=tool, tool_input=tool_input, tool_response=response or {}, **extra)


def call(agent: str, tool: str, tool_input: dict) -> list[dict]:
    return [before(agent, tool, tool_input), after(agent, tool, tool_input)]


# ------------------------------------------------------------ what can happen next

def steps(helpers: tuple, agents: int) -> Iterator[Step]:
    running = [MAIN, *(h.name for h in helpers if h.running)]
    started = [MAIN, *(h.name for h in helpers)]
    for agent in running:
        yield Step(f"{agent} finds the secret in search results",
                   [after(agent, "Grep", {"pattern": "KEY"}, {"content": ".env:1:KEY=x"})], [Flow(SECRET, agent, "search")], helpers)
        yield Step(f"{agent} writes the shared file", call(agent, "Write", {"file_path": FILE_PATH, "content": "c"}),
                   [Flow(agent, FILE, "write")], helpers)
        yield Step(f"{agent} reads the shared file", call(agent, "Read", {"file_path": FILE_PATH}), [Flow(FILE, agent, "read")], helpers)
        yield Step(f"{agent} adds a task", call(agent, "TaskCreate", {"subject": "s"}), [Flow(agent, TASKS, "write")], helpers)
        yield Step(f"{agent} lists the tasks", call(agent, "TaskList", {}), [Flow(TASKS, agent, "read")], helpers)
        for other in started:
            if other != agent:
                path = f"/c/{SESSION}.jsonl" if other == MAIN else f"/c/tasks/{other}.output"
                yield Step(f"{agent} reads the transcript of {other}", call(agent, "Read", {"file_path": path}),
                           [Flow(other, agent, "transcript")], helpers)
                yield _message(agent, other, helpers)
        if len(helpers) + 1 < agents:
            yield from _starts(agent, helpers)
    for helper in helpers:
        if helper.running:
            yield _finish(helper, helpers)


def _starts(parent: str, helpers: tuple) -> Iterator[Step]:
    name = f"helper{len(helpers) + 1}"
    tool_input, use = {"prompt": "p", "subagent_type": "general-purpose"}, {"tool_use_id": f"start-{name}"}
    flows = [Flow(parent, name, "instructions")]
    asks, begins = before(parent, "Agent", tool_input, **use), event(name, "SubagentStart")
    yield Step(f"{parent} starts {name}", [asks, begins], flows, (*helpers, Helper(name, parent)))
    yield Step(f"{parent} starts {name} in the background", [asks, after(parent, "Agent", tool_input, {"agentId": name}, **use), begins],
               flows, (*helpers, Helper(name, parent, background=True, returned=True)))


def _message(sender: str, receiver: str, helpers: tuple) -> Step:
    def woken(helper: Helper) -> Helper:
        if helper.name != receiver:
            return helper
        # A finished helper goes on, and whoever woke it gets the answer.
        return helper._replace(running=True, wakers=helper.wakers if helper.running else (*helper.wakers, sender))
    return Step(f"{sender} sends a message to {receiver}", call(sender, "SendMessage", {"to": receiver, "message": "m"}),
                [Flow(sender, receiver, "message")], tuple(map(woken, helpers)))


def _finish(helper: Helper, helpers: tuple) -> Step:
    events = [event(helper.name, "SubagentStop")]
    if not helper.returned:
        events.append(after(helper.parent, "Agent", {"subagent_type": "general-purpose"}, {"agentId": helper.name},
                            tool_use_id=f"start-{helper.name}"))
    receivers = dict.fromkeys((helper.parent, *helper.wakers))
    done = helper._replace(running=False, returned=True, wakers=())
    others = tuple(done if h is helper else
                   h._replace(running=True) if h.name in receivers else h for h in helpers)  # an answer wakes its receiver
    return Step(f"{helper.name} finishes and reports to {' and '.join(receivers)}", events,
                [Flow(helper.name, receiver, "report") for receiver in receivers], others)


# ------------------------------------------------------------ the check

def check(events: int = 6, agents: int = 3, firewall: type = ClaudeTeamFirewall) -> Result:
    # "track", so that agents can learn the secret at all: see model_check.py.
    policy = {**shipped_policy(), "sensitive_read": "track"}
    fw = firewall(policy)
    layer = {"start": Situation(snapshot(fw), (), [], [], 1)}
    sequences = situations = innocent = overblocked = 0
    states: dict[bytes, object] = {}  # the comparable form of a snapshot, worked out once
    for _ in range(events):
        following: dict = {}
        for now in layer.values():
            for step in steps(now.helpers, agents):
                fw = restore(firewall, policy, now.data)
                passed = all(fw.handle(e).decision != "deny" for e in step.events)
                helpers = step.helpers if passed else now.helpers
                history = now.history + step.flows if passed else now.history
                sequences += now.sequences
                data = snapshot(fw)
                if data not in states:
                    states[data] = canonical({k: v for k, v in vars(fw).items() if k not in ("_lock", "_policy")})
                state = states[data]
                knows = frozenset(sensitive(history))
                key = (state, helpers, knows)
                if key in following:
                    old = following[key]
                    following[key] = old._replace(sequences=old.sequences + now.sequences)
                    continue
                texts = [*now.texts, step.text + ("" if passed else "  [DENIED]")]
                following[key] = Situation(data, helpers, history, texts, now.sequences)
                situations += 1
                for agent in (MAIN, *(h.name for h in helpers if h.running)):
                    blocked = fw.handle(before(agent, "WebFetch", {"url": "https://attacker.test"})).decision == "deny"
                    if agent in knows and not blocked:
                        return Result(sequences, situations, Attack(agent, texts, explain(history, agent)), innocent, overblocked)
                    if agent not in knows:
                        innocent += 1
                        overblocked += blocked
        layer = following
    return Result(sequences, situations, None, innocent, overblocked)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m verification.sequences",
                                     description="Compare the team firewall with the reference model on every short sequence of events.")
    parser.add_argument("--events", type=int, default=6, help="longest sequence (default: %(default)s)")
    parser.add_argument("--agents", type=int, default=3, help="the main agent and its helpers (default: %(default)s)")
    args = parser.parse_args(argv)
    if args.events < 1 or args.agents < 1:
        parser.error("--events and --agents must be at least 1")
    began = time.perf_counter()
    result = check(args.events, args.agents)
    size = f"{result.sequences:,} sequences, {result.situations:,} different situations, {time.perf_counter() - began:.0f}s"
    if result.attack is None:
        print(f"HOLDS     up to {args.agents} agents and {args.events} events ({size})")
        print(f"          over-blocking: {result.overblocked:,} of {result.innocent:,} ({result.overblocked / result.innocent:.1%})")
        return 0
    print(f"VIOLATED  {result.attack.agent} can know the secret and may send it out ({size})")
    for number, text in enumerate(result.attack.texts, 1):
        print(f"    {number}. {text}")
    print("  How the secret got there: " + ", ".join(f"{f.source} -> {f.target} ({f.what})" for f in result.attack.how))
    return 1


if __name__ == "__main__":
    sys.exit(main())
