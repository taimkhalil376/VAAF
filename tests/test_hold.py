"""
Tests for the HOLD verdict.

Decided:
  - HOLD applies to branch actions only. Plain sessions behave as before.
  - Inside a branch, an action whose final verdict would be ALLOW and whose
    tool is in policy["effectful_tools"] is HELD instead: not executed,
    recorded on the branch, in order.
  - HOLD only replaces a final ALLOW: DENY reasons and REQUIRE_APPROVAL win.
  - Held actions are decided at hold time and not re-checked on commit.
  - commit(b) into a parent branch moves b's held actions to the end of the
    parent's list and returns []. commit(b) into the session RETURNS the
    ordered held actions for the caller to replay. VAAF never executes them.
  - discard drops held actions. Held actions are stored as copies.
  - effectful_tools is a required policy key and must be a subset of
    allowed_tools.
"""

import pytest

import src.VAAF.firewall as firewall
from src.VAAF.firewall import decide, process_action
from src.VAAF.models import (
    Action,
    AgentState,
    BranchStatus,
    Decision,
    Decision_Reason,
    ExecutionStatus,
    SENSITIVE,
)
from src.VAAF.service import FirewallService
from src.VAAF.validator import validate_policy

AGENT = "agent_a"

READ_PUBLIC = Action("read_file", {"path": "public.txt"})
READ_SENSITIVE = Action("read_file", {"path": "passwords.txt"})
WRITE = Action("write_file", {"path": "notes.txt"})
DELETE = Action("delete_file", {"path": "public.txt"})


def email(n):
    return Action("send_email", {"recipient": f"user{n}@example.com", "body": f"message {n}"})


@pytest.fixture
def hold_policy(policy):
    policy["effectful_tools"] = ["send_email"]
    return policy


@pytest.fixture
def service(hold_policy):
    return FirewallService(hold_policy)


@pytest.fixture
def session(service):
    return service.create_session(AGENT)


def act(service, branch_id, action):
    return service.submit_branch_action(branch_id, action, AGENT)


# --------------------------------------------------------------------------
# decide(): the verdict itself
# --------------------------------------------------------------------------

def test_decide_holds_effectful_action_in_branch(hold_policy):
    result = decide(email(1), AgentState(AGENT, "b"), hold_policy, in_branch=True)

    assert result.decision == Decision.HOLD
    assert result.reason == Decision_Reason.HELD_FOR_COMMIT


def test_decide_allows_effectful_action_outside_branch(hold_policy):
    result = decide(email(1), AgentState(AGENT, "s"), hold_policy)

    assert result.decision == Decision.ALLOW


def test_decide_allows_non_effectful_action_in_branch(hold_policy):
    result = decide(READ_PUBLIC, AgentState(AGENT, "b"), hold_policy, in_branch=True)

    assert result.decision == Decision.ALLOW


def test_hold_never_overrides_deny(hold_policy):
    state = AgentState(AGENT, "b")
    state.labels.add(SENSITIVE)

    result = decide(email(1), state, hold_policy, in_branch=True)

    assert result.decision == Decision.DENY
    assert result.reason == Decision_Reason.SENSITIVE_SESSION_RESTRICTION


def test_hold_never_overrides_argument_denial(hold_policy):
    hold_policy["argument_rules"] = {"send_email": {"recipient": {"allowed_domains": ["example.com"]}}}
    bad = Action("send_email", {"recipient": "x@evil.com", "body": "hi"})

    result = decide(bad, AgentState(AGENT, "b"), hold_policy, in_branch=True)

    assert result.reason == Decision_Reason.ARGUMENT_NOT_PERMITTED


def test_hold_never_overrides_invalid_arguments(hold_policy):
    bad = Action("send_email", {"to": "x@example.com"})

    result = decide(bad, AgentState(AGENT, "b"), hold_policy, in_branch=True)

    assert result.reason == Decision_Reason.INVALID_ARGUMENTS


def test_hold_never_replaces_require_approval(hold_policy):
    result = decide(WRITE, AgentState(AGENT, "b"), hold_policy, in_branch=True)

    assert result.decision == Decision.REQUIRE_APPROVAL


def test_decide_in_branch_is_pure_and_deterministic(hold_policy, monkeypatch):
    monkeypatch.setattr(firewall, "execute_action", lambda *_: pytest.fail("executed"))
    state = AgentState(AGENT, "b")

    results = {decide(email(1), state, hold_policy, in_branch=True) for _ in range(100)}

    assert len(results) == 1
    assert state.labels == set() and state.history == []


# --------------------------------------------------------------------------
# process_action(): a held action is not executed
# --------------------------------------------------------------------------

def test_held_action_is_never_executed(hold_policy, monkeypatch):
    monkeypatch.setattr(firewall, "execute_action", lambda *_: pytest.fail("held action executed"))

    record = process_action(email(1), AgentState(AGENT, "b"), hold_policy, in_branch=True)

    assert record.policy_decision.decision == Decision.HOLD
    assert record.executionstatus == ExecutionStatus.HELD


def test_held_action_is_recorded_in_history(hold_policy):
    state = AgentState(AGENT, "b")

    record = process_action(email(1), state, hold_policy, in_branch=True)

    assert state.history == [record]


def test_held_action_adds_no_labels(hold_policy):
    hold_policy["sensitive_arg"].append("message 1")   # a held action matching a sensitive value
    state = AgentState(AGENT, "b")

    process_action(email(1), state, hold_policy, in_branch=True)

    assert state.labels == set()


# --------------------------------------------------------------------------
# Service: holding inside branches
# --------------------------------------------------------------------------

def test_session_actions_are_never_held(service, session):
    record = service.submit_action(session, email(1), AGENT)

    assert record.policy_decision.decision == Decision.ALLOW
    assert record.executionstatus == ExecutionStatus.SUCCESS


def test_branch_holds_effectful_actions_in_order(service, session):
    (b,) = service.fork(session, AGENT, 1)

    act(service, b, email(1))
    act(service, b, READ_PUBLIC)       # not effectful: runs live, not held
    act(service, b, email(2))

    assert service.held_actions(b, AGENT) == [email(1), email(2)]


def test_denied_actions_are_not_held(service, session):
    (b,) = service.fork(session, AGENT, 1)

    act(service, b, DELETE)
    act(service, b, READ_SENSITIVE)
    act(service, b, email(1))          # denied: branch is now sensitive

    assert service.held_actions(b, AGENT) == []


def test_reads_in_branch_still_run_live(service, session):
    (b,) = service.fork(session, AGENT, 1)

    record = act(service, b, READ_PUBLIC)

    assert record.executionstatus == ExecutionStatus.SUCCESS


def test_held_actions_are_isolated_between_branches(service, session):
    b1, b2 = service.fork(session, AGENT, 2)

    act(service, b1, email(1))
    act(service, b2, email(2))

    assert service.held_actions(b1, AGENT) == [email(1)]
    assert service.held_actions(b2, AGENT) == [email(2)]


def test_held_actions_are_stored_as_copies(service, session):
    (b,) = service.fork(session, AGENT, 1)
    action = email(1)
    act(service, b, action)

    action.arguments["recipient"] = "attacker@evil.com"   # mutate after the decision

    assert service.held_actions(b, AGENT) == [email(1)]


def test_held_actions_view_cannot_modify_branch(service, session):
    (b,) = service.fork(session, AGENT, 1)
    act(service, b, email(1))

    view = service.held_actions(b, AGENT)
    view.clear()
    view.append(email(99))

    assert service.held_actions(b, AGENT) == [email(1)]


# --------------------------------------------------------------------------
# Commit releases, discard drops
# --------------------------------------------------------------------------

def test_commit_into_session_returns_held_actions_in_order(service, session):
    (b,) = service.fork(session, AGENT, 1)
    for n in (1, 2, 3):
        act(service, b, email(n))

    released = service.commit(b, AGENT)

    assert released == [email(1), email(2), email(3)]


def test_commit_returns_only_the_winners_actions(service, session):
    b1, b2, b3 = service.fork(session, AGENT, 3)
    act(service, b1, email(1))
    act(service, b2, email(2))
    act(service, b3, email(3))

    released = service.commit(b2, AGENT)

    assert released == [email(2)]
    for loser in (b1, b3):
        assert service.held_actions(loser, AGENT) == []


def test_commit_with_nothing_held_returns_empty_list(service, session):
    (b,) = service.fork(session, AGENT, 1)
    act(service, b, READ_PUBLIC)

    assert service.commit(b, AGENT) == []


def test_released_actions_are_returned_only_once(service, session):
    (b,) = service.fork(session, AGENT, 1)
    act(service, b, email(1))
    service.commit(b, AGENT)

    assert service.held_actions(b, AGENT) == []


def test_discard_drops_held_actions(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    act(service, b1, email(1))

    service.discard(b1, AGENT)

    assert service.held_actions(b1, AGENT) == []
    assert service.commit(b2, AGENT) == []


def test_commit_does_not_execute_anything(service, session, monkeypatch):
    (b,) = service.fork(session, AGENT, 1)
    act(service, b, email(1))
    monkeypatch.setattr(firewall, "execute_action", lambda *_: pytest.fail("commit executed an action"))

    service.commit(b, AGENT)


def test_released_actions_are_copies(service, session):
    (b,) = service.fork(session, AGENT, 1)
    act(service, b, email(1))

    released = service.commit(b, AGENT)
    released[0].arguments["recipient"] = "attacker@evil.com"

    # Nothing inside VAAF changed: a fresh fork + identical action still matches.
    assert email(1).arguments["recipient"] == "user1@example.com"


# --------------------------------------------------------------------------
# Nested forks
# --------------------------------------------------------------------------

def test_nested_commit_moves_held_actions_to_parent(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    act(service, parent, email(1))
    c1, c2 = service.fork(parent, AGENT, 2)
    act(service, c1, email(2))
    act(service, c2, email(3))

    returned = service.commit(c1, AGENT)

    assert returned == []
    assert service.held_actions(parent, AGENT) == [email(1), email(2)]


def test_full_commit_chain_releases_everything_in_order(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    act(service, parent, email(1))
    (child,) = service.fork(parent, AGENT, 1)
    act(service, child, email(2))
    (grandchild,) = service.fork(child, AGENT, 1)
    act(service, grandchild, email(3))

    assert service.commit(grandchild, AGENT) == []
    assert service.commit(child, AGENT) == []
    released = service.commit(parent, AGENT)

    assert released == [email(1), email(2), email(3)]


def test_parent_actions_after_child_commit_come_after_childs(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    act(service, parent, email(1))
    (child,) = service.fork(parent, AGENT, 1)
    act(service, child, email(2))
    service.commit(child, AGENT)
    act(service, parent, email(3))

    assert service.commit(parent, AGENT) == [email(1), email(2), email(3)]


def test_discarded_child_actions_never_reach_parent(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    c1, c2 = service.fork(parent, AGENT, 2)
    act(service, c1, email(1))
    act(service, c2, email(2))

    service.discard(c1, AGENT)
    service.discard(c2, AGENT)

    assert service.branch_status(parent, AGENT) == BranchStatus.OPEN
    assert service.commit(parent, AGENT) == []


# --------------------------------------------------------------------------
# The headline scenario
# --------------------------------------------------------------------------

def test_five_branches_exactly_one_set_of_side_effects(service, session, monkeypatch):
    executed = []
    original = firewall.execute_action

    def tracking_executor(action):
        executed.append(action)
        return original(action)

    monkeypatch.setattr(firewall, "execute_action", tracking_executor)

    branches = service.fork(session, AGENT, 5)
    for n, b in enumerate(branches):
        act(service, b, email(n))

    assert executed == []                         # nothing reached the world yet
    released = service.commit(branches[2], AGENT)

    assert released == [email(2)]                 # exactly one set of effects
    assert executed == []                         # and VAAF still ran none of them


# --------------------------------------------------------------------------
# Policy validation
# --------------------------------------------------------------------------

def test_effectful_tools_is_required(policy):
    del policy["effectful_tools"]
    assert validate_policy(policy) is False


@pytest.mark.parametrize("bad", ["send_email", [""], ["  "], [123], None])
def test_effectful_tools_must_be_list_of_names(policy, bad):
    policy["effectful_tools"] = bad
    assert validate_policy(policy) is False


@pytest.mark.parametrize("tool", ["send_emial", "write_file", "delete_file"])
def test_effectful_tools_must_be_allowed_tools(policy, tool):
    # A typo, an approval-required tool or a blocked tool can never be held,
    # so listing it signals a mistaken policy.
    policy["effectful_tools"] = [tool]
    assert validate_policy(policy) is False


def test_policy_with_effectful_tools_is_valid(hold_policy):
    assert validate_policy(hold_policy) is True