"""The reference model on histories whose answer is obvious to a person."""

import ast
import itertools
import random
from pathlib import Path

import pytest

from verification import reference
from verification.reference import SECRET, Flow, explain, sensitive

HISTORIES = {
    "nothing happened": ([], set()),
    "nobody read the secret": ([("main", "helper"), ("helper", "file"), ("file", "main")], set()),
    "one agent read it": ([(SECRET, "main")], {"main"}),
    "helper reports back": ([("main", "helper"), (SECRET, "helper"), ("helper", "main")], {"main", "helper"}),
    "helper does not report back": ([("main", "helper"), (SECRET, "helper")], {"helper"}),
    "report from before the secret was read": ([("helper", "main"), (SECRET, "helper")], {"helper"}),
    "helper inherits": ([(SECRET, "main"), ("main", "helper")], {"main", "helper"}),
    "helper started before the secret was read": ([("main", "helper"), (SECRET, "main")], {"main"}),
    "through a file": ([(SECRET, "a"), ("a", "file"), ("file", "b")], {"a", "file", "b"}),
    "file read before it was written": ([(SECRET, "a"), ("file", "b"), ("a", "file")], {"a", "file"}),
    "file read again later": ([(SECRET, "a"), ("file", "b"), ("a", "file"), ("file", "b")], {"a", "file", "b"}),
    "long chain": ([(SECRET, "a"), ("a", "b"), ("b", "file"), ("file", "c"), ("c", "d")], {"a", "b", "file", "c", "d"}),
    "chain in the wrong order": ([("c", "d"), ("b", "c"), ("a", "b"), (SECRET, "a")], {"a"}),
    "round trip": ([(SECRET, "a"), ("a", "b"), ("b", "a"), ("a", "a")], {"a", "b"}),
    "two separate groups": ([(SECRET, "a"), ("a", "b"), ("x", "y"), ("y", "x")], {"a", "b"}),
    "knowledge is never lost": ([(SECRET, "a"), ("b", "a"), ("c", "a"), ("a", "d")], {"a", "d"}),
}


def flows(pairs):
    return [Flow(*pair) for pair in pairs]


@pytest.mark.parametrize("name", HISTORIES)
def test_histories(name):
    history, expected = HISTORIES[name]
    assert sensitive(flows(history)) == expected


@pytest.mark.parametrize("name", HISTORIES)
def test_explanations(name):
    """The explanation is a chain from the secret to the holder, in the order of the history."""
    history, expected = HISTORIES[name]
    history = flows(history)
    for holder in {h for flow in history for h in flow[:2]} - {SECRET}:
        chain = explain(history, holder)
        assert bool(chain) is (holder in expected)
        if chain:
            assert chain[0].source == SECRET and chain[-1].target == holder
            assert all(a.target == b.source for a, b in itertools.pairwise(chain))
            rest = iter(history)
            assert all(flow in rest for flow in chain)


def test_random_histories_against_a_simple_simulation():
    """Reachability in the graph is the same as passing the secret on step by step."""
    source = random.Random(7)
    for _ in range(2000):
        holders = [SECRET, *"abcdef"[:source.randint(1, 6)]]
        history = [Flow(source.choice(holders), source.choice(holders[1:])) for _ in range(source.randint(0, 12))]
        knows = {SECRET}
        for flow in history:
            if flow.source in knows:
                knows.add(flow.target)
        assert sensitive(history) == knows - {SECRET}


def test_it_is_independent():
    """It would be worth little if it shared code with what it checks."""
    tree = ast.parse(Path(reference.__file__).read_text(encoding="utf-8"))
    imported = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    imported |= {name.name for node in ast.walk(tree) if isinstance(node, ast.Import) for name in node.names}
    assert imported == {"collections", "typing"}
