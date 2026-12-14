"""
Tests for fork branches.

Model (decided):
  - A Branch is its own object, forked from a session or from another branch
    (any depth).
  - At fork time each branch gets a COPY of its parent's labels; afterwards
    each branch's labels evolve on their own.
  - A session or branch with unresolved children is frozen: it refuses
    actions and further forks until the fork is resolved.
  - commit(b): b's labels merge into its parent (one level up), b's siblings
    and their subtrees are discarded, and the parent unfreezes. Labels reach
    the agent only when a top-level branch is committed into its session.
  - discard(b): b and its whole subtree are discarded. When no open children
    remain, the parent unfreezes with its labels unchanged.
  - Labels the agent gains OUTSIDE the fork (another session) still reach
    open branches; labels gained INSIDE a branch never leak sideways.

FirewallService API under test:
  fork(parent_id, agent_id, n) -> list[str]   (parent_id = session or branch id)
  submit_branch_action(branch_id, action, agent_id) -> ActionRecord
  commit(branch_id, agent_id) -> None
  discard(branch_id, agent_id) -> None
  branch_labels(branch_id, agent_id) -> set[str]
  branch_status(branch_id, agent_id) -> BranchStatus
  session_labels(session_id, agent_id) -> set[str]
"""

import uuid

import pytest

from src.VAAF.exception import (
    BranchAccessDeniedError,
    BranchNotFoundError,
    BranchStateError,
    VAAFError,
)
from src.VAAF.models import (
    Action,
    BranchStatus,
    Decision,
    Decision_Reason,
    ExecutionStatus,
    SENSITIVE,
)
from src.VAAF.service import FirewallService

AGENT = "agent_a"
OTHER = "agent_b"

READ_PUBLIC = Action("read_file", {"path": "public.txt"})
READ_SENSITIVE = Action("read_file", {"path": "passwords.txt"})
SEND_EMAIL = Action("send_email", {"recipient": "x@example.com", "body": "hi"})


@pytest.fixture
def service(policy):
    return FirewallService(policy)


@pytest.fixture
def session(service):
    return service.create_session(AGENT)


def act(service, branch_id, action, agent=AGENT):
    return service.submit_branch_action(branch_id, action, agent)


def taint(service, branch_id):
    record = act(service, branch_id, READ_SENSITIVE)
    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert SENSITIVE in service.branch_labels(branch_id, AGENT)


def email_reason(service, branch_id):
    return act(service, branch_id, SEND_EMAIL).policy_decision.reason


def email_allowed(service, branch_id):
    return act(service, branch_id, SEND_EMAIL).policy_decision.decision == Decision.ALLOW


# --------------------------------------------------------------------------
# Forking
# --------------------------------------------------------------------------

def test_fork_returns_n_distinct_branch_ids(service, session):
    branches = service.fork(session, AGENT, 5)

    assert len(branches) == 5
    assert len(set(branches)) == 5
    assert session not in branches
    for b in branches:
        uuid.UUID(b)


def test_new_branches_are_open_and_clean(service, session):
    for b in service.fork(session, AGENT, 3):
        assert service.branch_status(b, AGENT) == BranchStatus.OPEN
        assert service.branch_labels(b, AGENT) == set()


@pytest.mark.parametrize("n", [0, -1, 1.5, "3", True])
def test_fork_rejects_invalid_n(service, session, n):
    with pytest.raises(ValueError):
        service.fork(session, AGENT, n)


def test_fork_of_one_branch_is_allowed(service, session):
    assert len(service.fork(session, AGENT, 1)) == 1


def test_branches_inherit_parent_labels_at_fork(service, session):
    service.submit_action(session, READ_SENSITIVE, AGENT)

    for b in service.fork(session, AGENT, 3):
        assert SENSITIVE in service.branch_labels(b, AGENT)
        assert email_reason(service, b) == Decision_Reason.SENSITIVE_SESSION_RESTRICTION


def test_branches_inherit_agent_labels_from_other_sessions(service, session):
    other_session = service.create_session(AGENT)
    service.submit_action(other_session, READ_SENSITIVE, AGENT)

    (b,) = service.fork(session, AGENT, 1)

    assert SENSITIVE in service.branch_labels(b, AGENT)


def test_fork_unknown_parent_raises_not_found(service):
    with pytest.raises(VAAFError):
        service.fork(str(uuid.uuid4()), AGENT, 2)


# --------------------------------------------------------------------------
# Isolation between branches
# --------------------------------------------------------------------------

def test_label_in_one_branch_does_not_reach_siblings(service, session):
    b1, b2, b3 = service.fork(session, AGENT, 3)

    taint(service, b1)

    assert email_reason(service, b1) == Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    assert email_allowed(service, b2)
    assert email_allowed(service, b3)


def test_branch_label_does_not_reach_session_or_agent_before_commit(service, session):
    (b,) = service.fork(session, AGENT, 1)
    taint(service, b)

    other_session = service.create_session(AGENT)

    assert SENSITIVE not in service.session_labels(other_session, AGENT)


def test_agent_labels_gained_after_fork_reach_open_branches(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    other_session = service.create_session(AGENT)

    service.submit_action(other_session, READ_SENSITIVE, AGENT)

    assert email_reason(service, b1) == Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    assert email_reason(service, b2) == Decision_Reason.SENSITIVE_SESSION_RESTRICTION


def test_branch_actions_use_the_firewall(service, session):
    (b,) = service.fork(session, AGENT, 1)

    record = act(service, b, Action("delete_file", {"path": "public.txt"}))

    assert record.policy_decision.decision == Decision.DENY
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED


# --------------------------------------------------------------------------
# Frozen parents
# --------------------------------------------------------------------------

def test_forked_session_refuses_actions(service, session):
    service.fork(session, AGENT, 2)

    with pytest.raises(BranchStateError):
        service.submit_action(session, READ_PUBLIC, AGENT)


def test_forked_session_cannot_be_forked_again(service, session):
    service.fork(session, AGENT, 2)

    with pytest.raises(BranchStateError):
        service.fork(session, AGENT, 2)


def test_forked_branch_is_frozen(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    service.fork(parent, AGENT, 2)

    assert service.branch_status(parent, AGENT) == BranchStatus.FORKED
    with pytest.raises(BranchStateError):
        act(service, parent, READ_PUBLIC)
    with pytest.raises(BranchStateError):
        service.fork(parent, AGENT, 2)
    with pytest.raises(BranchStateError):
        service.commit(parent, AGENT)


def test_session_unfreezes_after_commit(service, session):
    b1, _ = service.fork(session, AGENT, 2)
    service.commit(b1, AGENT)

    record = service.submit_action(session, READ_PUBLIC, AGENT)

    assert record.policy_decision.decision == Decision.ALLOW


def test_session_can_be_forked_again_after_commit(service, session):
    b1, _ = service.fork(session, AGENT, 2)
    service.commit(b1, AGENT)

    assert len(service.fork(session, AGENT, 3)) == 3


# --------------------------------------------------------------------------
# Commit
# --------------------------------------------------------------------------

def test_commit_marks_winner_and_discards_siblings(service, session):
    b1, b2, b3 = service.fork(session, AGENT, 3)

    service.commit(b2, AGENT)

    assert service.branch_status(b2, AGENT) == BranchStatus.COMMITTED
    assert service.branch_status(b1, AGENT) == BranchStatus.DISCARDED
    assert service.branch_status(b3, AGENT) == BranchStatus.DISCARDED


def test_committed_branch_labels_reach_session_and_agent(service, session):
    b1, _ = service.fork(session, AGENT, 2)
    taint(service, b1)

    service.commit(b1, AGENT)

    assert SENSITIVE in service.session_labels(session, AGENT)
    other_session = service.create_session(AGENT)
    assert SENSITIVE in service.session_labels(other_session, AGENT)
    assert service.submit_action(other_session, SEND_EMAIL, AGENT).policy_decision.reason == (
        Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    )


def test_discarded_sibling_labels_vanish_on_commit(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    taint(service, b2)          # the loser saw the secret

    service.commit(b1, AGENT)   # the clean branch wins

    assert SENSITIVE not in service.session_labels(session, AGENT)
    assert service.submit_action(session, SEND_EMAIL, AGENT).policy_decision.decision == Decision.ALLOW


def test_only_one_branch_of_a_fork_can_be_committed(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    service.commit(b1, AGENT)

    with pytest.raises(BranchStateError):
        service.commit(b2, AGENT)


def test_branch_cannot_be_committed_twice(service, session):
    (b,) = service.fork(session, AGENT, 1)
    service.commit(b, AGENT)

    with pytest.raises(BranchStateError):
        service.commit(b, AGENT)


@pytest.mark.parametrize("final", ["commit", "discard"])
def test_resolved_branch_refuses_actions(service, session, final):
    b1, b2 = service.fork(session, AGENT, 2)
    getattr(service, final)(b1, AGENT)

    with pytest.raises(BranchStateError):
        act(service, b1, READ_PUBLIC)


def test_discarded_sibling_refuses_actions_after_commit(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    service.commit(b1, AGENT)

    with pytest.raises(BranchStateError):
        act(service, b2, READ_PUBLIC)


# --------------------------------------------------------------------------
# Discard
# --------------------------------------------------------------------------

def test_discard_marks_branch_discarded(service, session):
    b1, b2 = service.fork(session, AGENT, 2)

    service.discard(b1, AGENT)

    assert service.branch_status(b1, AGENT) == BranchStatus.DISCARDED
    assert service.branch_status(b2, AGENT) == BranchStatus.OPEN


def test_discarded_labels_never_reach_session(service, session):
    (b,) = service.fork(session, AGENT, 1)
    taint(service, b)

    service.discard(b, AGENT)

    assert SENSITIVE not in service.session_labels(session, AGENT)


def test_discarding_all_branches_unfreezes_session(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    service.discard(b1, AGENT)

    with pytest.raises(BranchStateError):          # b2 still open
        service.submit_action(session, READ_PUBLIC, AGENT)

    service.discard(b2, AGENT)

    assert service.submit_action(session, READ_PUBLIC, AGENT).policy_decision.decision == Decision.ALLOW


@pytest.mark.parametrize("final", ["commit", "discard"])
def test_resolved_branch_cannot_be_discarded(service, session, final):
    b1, _ = service.fork(session, AGENT, 2)
    getattr(service, final)(b1, AGENT)

    with pytest.raises(BranchStateError):
        service.discard(b1, AGENT)


# --------------------------------------------------------------------------
# Nested forks
# --------------------------------------------------------------------------

def test_nested_branches_inherit_from_their_parent_branch(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    taint(service, parent)

    for child in service.fork(parent, AGENT, 2):
        assert SENSITIVE in service.branch_labels(child, AGENT)


def test_commit_nested_merges_one_level_up_only(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    c1, c2 = service.fork(parent, AGENT, 2)
    taint(service, c1)

    service.commit(c1, AGENT)

    assert service.branch_status(parent, AGENT) == BranchStatus.OPEN
    assert SENSITIVE in service.branch_labels(parent, AGENT)
    assert service.branch_status(c2, AGENT) == BranchStatus.DISCARDED
    # Not yet in the session: the parent branch itself is still uncommitted.
    assert SENSITIVE not in service.session_labels(session, AGENT)


def test_labels_reach_session_after_full_commit_chain(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    (child,) = service.fork(parent, AGENT, 1)
    (grandchild,) = service.fork(child, AGENT, 1)
    taint(service, grandchild)

    service.commit(grandchild, AGENT)
    service.commit(child, AGENT)
    assert SENSITIVE not in service.session_labels(session, AGENT)

    service.commit(parent, AGENT)
    assert SENSITIVE in service.session_labels(session, AGENT)


def test_parent_can_act_again_after_child_commit(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    (child,) = service.fork(parent, AGENT, 1)
    service.commit(child, AGENT)

    assert act(service, parent, READ_PUBLIC).policy_decision.decision == Decision.ALLOW


def test_parent_unfreezes_when_all_children_discarded(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    c1, c2 = service.fork(parent, AGENT, 2)
    taint(service, c1)

    service.discard(c1, AGENT)
    service.discard(c2, AGENT)

    assert service.branch_status(parent, AGENT) == BranchStatus.OPEN
    assert SENSITIVE not in service.branch_labels(parent, AGENT)


def test_discard_is_recursive(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    c1, c2 = service.fork(parent, AGENT, 2)
    (g1,) = service.fork(c1, AGENT, 1)

    service.discard(parent, AGENT)

    for b in (parent, c1, c2, g1):
        assert service.branch_status(b, AGENT) == BranchStatus.DISCARDED


def test_committing_a_branch_discards_siblings_subtrees(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    c1, c2 = service.fork(b2, AGENT, 2)

    service.commit(b1, AGENT)

    for b in (b2, c1, c2):
        assert service.branch_status(b, AGENT) == BranchStatus.DISCARDED


def test_cannot_commit_child_of_discarded_parent(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    (child,) = service.fork(b2, AGENT, 1)
    service.commit(b1, AGENT)     # b2 and child discarded

    with pytest.raises(BranchStateError):
        service.commit(child, AGENT)


# --------------------------------------------------------------------------
# Ownership and unknown branches
# --------------------------------------------------------------------------

def test_other_agent_cannot_fork_my_session(service, session):
    with pytest.raises((PermissionError, VAAFError)):
        service.fork(session, OTHER, 2)


@pytest.mark.parametrize("operation", ["act", "commit", "discard", "fork", "labels", "status"])
def test_other_agent_cannot_use_my_branch(service, session, operation):
    (b,) = service.fork(session, AGENT, 1)
    calls = {
        "act": lambda: act(service, b, READ_PUBLIC, agent=OTHER),
        "commit": lambda: service.commit(b, OTHER),
        "discard": lambda: service.discard(b, OTHER),
        "fork": lambda: service.fork(b, OTHER, 2),
        "labels": lambda: service.branch_labels(b, OTHER),
        "status": lambda: service.branch_status(b, OTHER),
    }

    with pytest.raises(BranchAccessDeniedError):
        calls[operation]()

    # ...and the failed attempt changed nothing.
    assert service.branch_status(b, AGENT) == BranchStatus.OPEN


@pytest.mark.parametrize("operation", ["act", "commit", "discard", "labels", "status"])
def test_unknown_branch_raises_not_found(service, operation):
    missing = str(uuid.uuid4())
    calls = {
        "act": lambda: act(service, missing, READ_PUBLIC),
        "commit": lambda: service.commit(missing, AGENT),
        "discard": lambda: service.discard(missing, AGENT),
        "labels": lambda: service.branch_labels(missing, AGENT),
        "status": lambda: service.branch_status(missing, AGENT),
    }

    with pytest.raises(BranchNotFoundError):
        calls[operation]()


def test_branch_errors_are_vaaf_errors():
    for exc in (BranchNotFoundError, BranchAccessDeniedError, BranchStateError):
        assert issubclass(exc, VAAFError)
        assert not issubclass(exc, (KeyError, PermissionError))


def test_session_id_is_not_a_branch_id(service, session):
    with pytest.raises(BranchNotFoundError):
        act(service, session, READ_PUBLIC)


# --------------------------------------------------------------------------
# Closing a session
# --------------------------------------------------------------------------

def test_closing_session_removes_its_branches(service, session):
    (parent,) = service.fork(session, AGENT, 1)
    (child,) = service.fork(parent, AGENT, 1)

    service.close_session(session, AGENT)

    for b in (parent, child):
        with pytest.raises(BranchNotFoundError):
            service.branch_status(b, AGENT)


def test_closing_session_does_not_leak_uncommitted_labels(service, session):
    (b,) = service.fork(session, AGENT, 1)
    taint(service, b)

    service.close_session(session, AGENT)
    fresh = service.create_session(AGENT)

    assert SENSITIVE not in service.session_labels(fresh, AGENT)


# --------------------------------------------------------------------------
# The headline scenario
# --------------------------------------------------------------------------

def test_five_branches_one_winner(service, session):
    branches = service.fork(session, AGENT, 5)
    taint(service, branches[0])
    taint(service, branches[3])

    winner = branches[1]
    assert email_allowed(service, winner)
    service.commit(winner, AGENT)

    statuses = [service.branch_status(b, AGENT) for b in branches]
    assert statuses.count(BranchStatus.COMMITTED) == 1
    assert statuses.count(BranchStatus.DISCARDED) == 4
    assert SENSITIVE not in service.session_labels(session, AGENT)