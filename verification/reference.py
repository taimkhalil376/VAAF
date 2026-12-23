"""Who can know the secret? A definition that knows nothing about VAAF.

A history is a list of flows: "at this point, what A knows reached B". A and B are
agents, files, or anything else that can hold data. From it, a graph is built with one
node per holder and moment:

    (holder, t) -> (holder, t + 1)    what somebody knows, they keep knowing
    (A, t)      -> (B, t + 1)         the flow at moment t

Whoever can be reached from the secret at the end is sensitive. Because every edge leads
to the next moment, a flow only counts if the secret had arrived before it: a report that
was sent before its author read the secret does not carry it.

This file must stay independent. It imports nothing from src/VAAF and nothing from
model_check.py, so that a mistake there is not repeated here.
"""

from collections import deque
from typing import NamedTuple

SECRET = "the secret"


class Flow(NamedTuple):
    source: str
    target: str
    what: str = ""  # for people who read the explanation


Node = tuple[str, int]  # (holder, moment)


def graph(history: list[Flow]) -> dict[Node, list[tuple[Node, Flow | None]]]:
    """For each node, where data can go from there, and by which flow (None: it stays)."""
    holders = {SECRET} | {holder for flow in history for holder in flow[:2]}
    edges: dict[Node, list[tuple[Node, Flow | None]]] = {}
    for moment, flow in enumerate(history):
        for holder in holders:
            edges[holder, moment] = [((holder, moment + 1), None)]
        edges[flow.source, moment].append(((flow.target, moment + 1), flow))
    return edges


def _search(history: list[Flow]) -> dict[Node, tuple[Node, Flow | None] | None]:
    """Every node the secret reaches, and how it got there first."""
    edges, start = graph(history), (SECRET, 0)
    reached: dict[Node, tuple[Node, Flow | None] | None] = {start: None}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        for following, flow in edges.get(node, []):
            if following not in reached:
                reached[following] = (node, flow)
                queue.append(following)
    return reached


def sensitive(history: list[Flow]) -> set[str]:
    """Everyone and everything that can hold the secret after this history."""
    end = len(history)
    return {holder for holder, moment in _search(history) if moment == end and holder != SECRET}


def explain(history: list[Flow], holder: str) -> list[Flow]:
    """A chain of flows by which the secret can have reached the holder. Empty if it cannot."""
    reached, node = _search(history), (holder, len(history))
    chain = []
    while reached.get(node):
        node, flow = reached[node]
        if flow is not None:
            chain.append(flow)
    return chain[::-1]
