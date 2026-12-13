"""
Tests for the decision/execution split.

decide(action, agent_state, policy) -> PolicyDecision
    Pure: never executes, never mutates the agent state or the policy, never
    touches the network, and always returns the same verdict for the same
    inputs. This is what the egress proxy will call on every request.

record_outcome(action, agent_state, policy, status) -> None
    Applied AFTER the action ran (or didn't). The only place labels are added
    as a result of an action.

process_action keeps its old behaviour by composing the two.
"""

import copy
import socket

import pytest

import src.VAAF.firewall as firewall
from src.VAAF.firewall import decide, record_outcome, process_action
from src.VAAF.models import (
    Action,
    AgentState,
    Decision,
    Decision_Reason,
    ExecutionStatus,
    SENSITIVE,
)

EMAIL_RULES = {"send_email": {"recipient": {"allowed_domains": ["example.com"]}}}

READ_PUBLIC = Action("read_file", {"path": "public.txt"})
READ_SENSITIVE = Action("read_file", {"path": "passwords.txt"})
READ_MISSING = Action("read_file", {"path": "missing.txt"})
SEND_INTERNAL = Action("send_email", {"recipient": "a@example.com", "body": "hi"})
SEND_EXTERNAL = Action("send_email", {"recipient": "a@evil.com", "body": "hi"})
DELETE = Action("delete_file", {"path": "public.txt"})
WRITE = Action("write_file", {"path": "notes.txt"})
UNKNOWN = Action("launch_rocket", {})
BAD_ARGS = Action("read_file", {"filename": "public.txt"})

# (action, labels on the agent, expected decision, expected reason)
DECISION_TABLE = [
    (READ_PUBLIC, set(), Decision.ALLOW, Decision_Reason.ALLOWED_TOOL),
    (READ_SENSITIVE, set(), Decision.ALLOW, Decision_Reason.ALLOWED_TOOL),
    (SEND_INTERNAL, set(), Decision.ALLOW, Decision_Reason.ALLOWED_TOOL),
    (SEND_EXTERNAL, set(), Decision.DENY, Decision_Reason.ARGUMENT_NOT_PERMITTED),
    (DELETE, set(), Decision.DENY, Decision_Reason.BLOCKED_TOOL),
    (WRITE, set(), Decision.REQUIRE_APPROVAL, Decision_Reason.APPROVAL_REQUIRED),
    (UNKNOWN, set(), Decision.DENY, Decision_Reason.DEFAULT_DENY),
    (BAD_ARGS, set(), Decision.DENY, Decision_Reason.INVALID_ARGUMENTS),
    (SEND_INTERNAL, {SENSITIVE}, Decision.DENY, Decision_Reason.SENSITIVE_SESSION_RESTRICTION),
    (WRITE, {SENSITIVE}, Decision.DENY, Decision_Reason.SENSITIVE_SESSION_RESTRICTION),
    (READ_PUBLIC, {SENSITIVE}, Decision.ALLOW, Decision_Reason.ALLOWED_TOOL),
]

TABLE_IDS = [
    f"{a.tool}-{'+'.join(sorted(labels)) or 'clean'}-{reason.value}"
    for a, labels, _, reason in DECISION_TABLE
]


@pytest.fixture
def rules_policy(policy):
    policy["argument_rules"] = EMAIL_RULES
    return policy


def make_state(labels=frozenset()):
    state = AgentState("agent_1", "session_1")
    state.labels |= set(labels)
    return state


# --------------------------------------------------------------------------
# decide: the verdicts
# --------------------------------------------------------------------------

@pytest.mark.parametrize("action, labels, decision, reason", DECISION_TABLE, ids=TABLE_IDS)
def test_decide_returns_expected_verdict(rules_policy, action, labels, decision, reason):
    result = decide(action, make_state(labels), rules_policy)

    assert result.decision == decision
    assert result.reason == reason


@pytest.mark.parametrize("action, labels, decision, reason", DECISION_TABLE, ids=TABLE_IDS)
def test_process_action_uses_the_same_verdict_as_decide(rules_policy, action, labels, decision, reason):
    # The refactor must not change behaviour: process_action's verdict is
    # exactly decide's verdict.
    expected = decide(action, make_state(labels), rules_policy)

    record = process_action(action, make_state(labels), rules_policy)

    assert record.policy_decision == expected


def test_decide_rejects_malformed_action(rules_policy):
    with pytest.raises(ValueError):
        decide(Action("   ", {}), make_state(), rules_policy)


# --------------------------------------------------------------------------
# decide: purity
# --------------------------------------------------------------------------

@pytest.mark.parametrize("action, labels, decision, reason", DECISION_TABLE, ids=TABLE_IDS)
def test_decide_never_executes(rules_policy, monkeypatch, action, labels, decision, reason):
    def exploding_executor(*args, **kwargs):
        pytest.fail("decide() reached the executor")

    monkeypatch.setattr(firewall, "execute_action", exploding_executor)

    decide(action, make_state(labels), rules_policy)


@pytest.mark.parametrize("action, labels, decision, reason", DECISION_TABLE, ids=TABLE_IDS)
def test_decide_does_not_mutate_agent_state(rules_policy, action, labels, decision, reason):
    state = make_state(labels)
    before = copy.deepcopy(state)

    decide(action, state, rules_policy)

    assert state.labels == before.labels
    assert state.history == before.history


def test_decide_does_not_mutate_policy(rules_policy):
    before = copy.deepcopy(rules_policy)

    for action, labels, _, _ in DECISION_TABLE:
        decide(action, make_state(labels), rules_policy)

    assert rules_policy == before


def test_decide_does_not_mutate_action(rules_policy):
    action = Action("send_email", {"recipient": "a@evil.com", "body": "hi"})
    before = copy.deepcopy(action)

    decide(action, make_state(), rules_policy)

    assert action == before


def test_decide_makes_no_network_calls(rules_policy, monkeypatch):
    def no_network(*args, **kwargs):
        pytest.fail("decide() opened a socket")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)

    for action, labels, _, _ in DECISION_TABLE:
        decide(action, make_state(labels), rules_policy)


# --------------------------------------------------------------------------
# decide: determinism
# --------------------------------------------------------------------------

@pytest.mark.parametrize("action, labels, decision, reason", DECISION_TABLE, ids=TABLE_IDS)
def test_decide_is_deterministic(rules_policy, action, labels, decision, reason):
    results = {decide(action, make_state(labels), rules_policy) for _ in range(200)}

    assert len(results) == 1


def test_decide_does_not_depend_on_history(rules_policy):
    # Only labels carry state between actions; a long history of harmless
    # actions must not change the verdict.
    fresh = make_state()
    busy = make_state()
    for _ in range(50):
        process_action(READ_PUBLIC, busy, rules_policy)

    assert decide(SEND_INTERNAL, fresh, rules_policy) == decide(SEND_INTERNAL, busy, rules_policy)


def test_decide_does_not_depend_on_agent_or_session_id(rules_policy):
    a = AgentState("agent_1", "session_1")
    b = AgentState("someone_else", "another_session")

    for action, _, _, _ in DECISION_TABLE:
        assert decide(action, a, rules_policy) == decide(action, b, rules_policy)


# --------------------------------------------------------------------------
# record_outcome
# --------------------------------------------------------------------------

def test_successful_sensitive_action_adds_sensitive_label(rules_policy):
    state = make_state()

    record_outcome(READ_SENSITIVE, state, rules_policy, ExecutionStatus.SUCCESS)

    assert SENSITIVE in state.labels


@pytest.mark.parametrize("status", [ExecutionStatus.FAILED, ExecutionStatus.NOT_EXECUTED])
def test_unsuccessful_sensitive_action_adds_no_label(rules_policy, status):
    state = make_state()

    record_outcome(READ_SENSITIVE, state, rules_policy, status)

    assert state.labels == set()


def test_successful_non_sensitive_action_adds_no_label(rules_policy):
    state = make_state()

    record_outcome(READ_PUBLIC, state, rules_policy, ExecutionStatus.SUCCESS)

    assert state.labels == set()


def test_record_outcome_never_removes_labels(rules_policy):
    state = make_state({SENSITIVE, "other_label"})

    for action in (READ_PUBLIC, READ_MISSING, DELETE):
        for status in ExecutionStatus:
            record_outcome(action, state, rules_policy, status)

    assert state.labels >= {SENSITIVE, "other_label"}


def test_record_outcome_is_idempotent(rules_policy):
    state = make_state()

    record_outcome(READ_SENSITIVE, state, rules_policy, ExecutionStatus.SUCCESS)
    record_outcome(READ_SENSITIVE, state, rules_policy, ExecutionStatus.SUCCESS)

    assert state.labels == {SENSITIVE}


def test_record_outcome_does_not_touch_history(rules_policy):
    state = make_state()

    record_outcome(READ_SENSITIVE, state, rules_policy, ExecutionStatus.SUCCESS)

    assert state.history == []


# --------------------------------------------------------------------------
# The two together reproduce the old flow
# --------------------------------------------------------------------------

def test_decide_then_record_matches_process_action(rules_policy):
    # Simulates what the proxy will do: decide, forward the request itself,
    # then report the outcome.
    via_proxy = make_state()
    via_firewall = make_state()

    for action in (READ_PUBLIC, READ_SENSITIVE, SEND_INTERNAL, READ_PUBLIC):
        verdict = decide(action, via_proxy, rules_policy)
        status = ExecutionStatus.SUCCESS if verdict.decision == Decision.ALLOW else ExecutionStatus.NOT_EXECUTED
        record_outcome(action, via_proxy, rules_policy, status)

        record = process_action(action, via_firewall, rules_policy)
        assert record.policy_decision == verdict

    assert via_proxy.labels == via_firewall.labels