"""Draw the agent tree of each session in a VAAF hook log (`vaaf tree`)."""

from collections import defaultdict

MAIN = "main"


def build(lines: list[dict]) -> dict:
    """session -> {"children": parent -> [child], "tools": agent -> [str], "orphans": set}"""
    sessions = defaultdict(lambda: {"children": defaultdict(list), "tools": defaultdict(list),
                                    "types": {}, "seen": set()})
    for line in lines:
        s = sessions[line.get("session_id") or "?"]
        agent = line.get("agent_id") or MAIN
        s["seen"].add(agent)
        if line.get("agent_type"):
            s["types"].setdefault(agent, line["agent_type"])
        if line.get("spawned_agent_id"):
            child = line["spawned_agent_id"]
            if child not in s["children"][agent]:
                s["children"][agent].append(child)
            s["seen"].add(child)
        if line.get("event") == "PreToolUse" and line.get("tool_name"):
            target = next(iter((line.get("target") or {}).values()), "")
            verdict = f" [{line['verdict'].upper()}]" if line.get("verdict") not in (None, "pass") else ""
            s["tools"][agent].append(f"{line['tool_name']} {target}".strip() + verdict)
    for s in sessions.values():
        linked = {c for kids in s["children"].values() for c in kids}
        s["orphans"] = s["seen"] - linked - {MAIN}
    return sessions


def show(s: dict, agent: str, depth: int, out: list[str]) -> None:
    pad = "  " * depth
    kind = f" ({s['types'][agent]})" if agent in s["types"] else ""
    out.append(f"{pad}{agent}{kind}")
    for tool in s["tools"][agent]:
        out.append(f"{pad}  - {tool}")
    for child in s["children"][agent]:
        show(s, child, depth + 1, out)


def render(lines: list[dict]) -> str:
    out = []
    for session, s in build(lines).items():
        out.append(f"session {session}")
        show(s, MAIN, 1, out)
        for orphan in sorted(s["orphans"]):
            out.append("  parent not known yet:")
            show(s, orphan, 2, out)
    return "\n".join(out)
