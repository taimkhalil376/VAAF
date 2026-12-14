"""
Tests for the proxy path: decide now, report the outcome later.

FirewallService API under test:
  decide_request(target_id, action, agent_id) -> (PolicyDecision, decision_id | None)
      target_id is a session or a branch. Nothing is executed.
      ALLOW  -> a decision_id is returned; the caller forwards the request and
                then calls report_outcome.
      HOLD   -> the action is stored on the branch (released by commit).
      DENY / REQUIRE_APPROVAL -> no decision_id.
  report_outcome(decision_id, agent_id, succeeded: bool) -> None
      Applies record_outcome (labels) for exactly the action that was
      allowed. Each decision_id is accepted once; unknown ids are refused.

Safety rules (decided):
  - A session or branch with unreported outcomes cannot be forked or
    committed: otherwise a sensitive read could escape its label.
  - Discarding a branch or closing a session drops its pending decisions.
"""

import uuid

import pytest

import src.VAAF.firewall as firewall
from src.VAAF.exception import (
    BranchAccessDeniedError,
    BranchStateError,
    DecisionNotFoundError,
    VAAFError,
)
from src.VAAF.models import Action, Decision, Decision_Reason, SENSITIVE, http_action
from src.VAAF.service import FirewallService

AGENT = "agent_a"
OTHER = "agent_b"

HTTP_TOOLS = [f"http.{m}" for m in ("get", "head", "post", "put", "patch", "delete")]
WRITE_TOOLS = ["http.post", "http.put", "http.patch", "http.delete"]

GET_PUBLIC = http_action("get", "api.example.com", "/public")
GET_SECRET = http_action("get", "api.example.com", "/admin/secrets")
POST_ISSUE = http_action("post", "api.example.com", "/issues", '{"title": "x"}')
DELETE_FILE = Action("delete_file", {"path": "public.txt"})


@pytest.fixture
def service(policy):
    policy["allowed_tools"] += HTTP_TOOLS
    policy["effectful_tools"] = list(WRITE_TOOLS)
    policy["restricted_after_sensitive_access"] += WRITE_TOOLS
    policy["sensitive_arg"].append("/admin/secrets")
    policy["argument_rules"] = {
        tool: {"host": {"allowed_hosts": ["api.example.com"]}} for tool in HTTP_TOOLS
    }
    return FirewallService(policy)


@pytest.fixture
def session(service):
    return service.create_session(AGENT)


def allow(service, target, action, agent=AGENT):
    verdict, decision_id = service.decide_request(target, action, agent)
    assert verdict.decision == Decision.ALLOW
    assert decision_id is not None
    return decision_id


# --------------------------------------------------------------------------
# decide_request
# --------------------------------------------------------------------------

def test_allowed_request_gets_a_decision_id(service, session):
    verdict, decision_id = service.decide_request(session, GET_PUBLIC, AGENT)

    assert verdict.decision == Decision.ALLOW
    uuid.UUID(decision_id)


def test_decision_ids_are_unique(service, session):
    ids = {allow(service, session, GET_PUBLIC) for _ in range(20)}

    assert len(ids) == 20


@pytest.mark.parametrize("action, reason", [
    (DELETE_FILE, Decision_Reason.BLOCKED_TOOL),
    (http_action("get", "evil.com", "/"), Decision_Reason.ARGUMENT_NOT_PERMITTED),
    (Action("write_file", {"path": "x"}), Decision_Reason.APPROVAL_REQUIRED),
])
def test_non_allowed_request_gets_no_decision_id(service, session, action, reason):
    verdict, decision_id = service.decide_request(session, action, AGENT)

    assert verdict.reason == reason
    assert decision_id is None


def test_decide_request_never_executes(service, session, monkeypatch):
    monkeypatch.setattr(firewall, "execute_action", lambda *_: pytest.fail("executed"))
    (b,) = service.fork(session, AGENT, 1)

    service.decide_request(b, GET_PUBLIC, AGENT)
    service.decide_request(b, POST_ISSUE, AGENT)


def test_write_in_branch_is_held(service, session):
    (b,) = service.fork(session, AGENT, 1)

    verdict, decision_id = service.decide_request(b, POST_ISSUE, AGENT)

    assert verdict.decision == Decision.HOLD
    assert decision_id is None
    assert service.held_actions(b, AGENT) == [POST_ISSUE]


def test_write_in_session_is_allowed_not_held(service, session):
    verdict, decision_id = service.decide_request(session, POST_ISSUE, AGENT)

    assert verdict.decision == Decision.ALLOW
    assert decision_id is not None


def test_decide_request_on_unknown_target_fails(service):
    with pytest.raises(VAAFError):
        service.decide_request(str(uuid.uuid4()), GET_PUBLIC, AGENT)


def test_decide_request_on_other_agents_branch_is_denied(service, session):
    (b,) = service.fork(session, AGENT, 1)

    with pytest.raises(BranchAccessDeniedError):
        service.decide_request(b, GET_PUBLIC, OTHER)


def test_decide_request_on_other_agents_session_is_denied(service, session):
    with pytest.raises((PermissionError, VAAFError)):
        service.decide_request(session, GET_PUBLIC, OTHER)


def test_decide_request_on_forked_session_is_refused(service, session):
    service.fork(session, AGENT, 2)

    with pytest.raises(BranchStateError):
        service.decide_request(session, GET_PUBLIC, AGENT)


def test_decide_request_on_resolved_branch_is_refused(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    service.commit(b1, AGENT)

    with pytest.raises(BranchStateError):
        service.decide_request(b2, GET_PUBLIC, AGENT)


# --------------------------------------------------------------------------
# report_outcome: labels come only from real, reported outcomes
# --------------------------------------------------------------------------

def test_successful_sensitive_read_taints_session_and_agent(service, session):
    decision_id = allow(service, session, GET_SECRET)

    service.report_outcome(decision_id, AGENT, succeeded=True)

    assert SENSITIVE in service.session_labels(session, AGENT)
    other = service.create_session(AGENT)
    assert SENSITIVE in service.session_labels(other, AGENT)


def test_failed_sensitive_read_does_not_taint(service, session):
    decision_id = allow(service, session, GET_SECRET)

    service.report_outcome(decision_id, AGENT, succeeded=False)

    assert SENSITIVE not in service.session_labels(session, AGENT)


def test_unreported_sensitive_read_does_not_taint_yet(service, session):
    allow(service, session, GET_SECRET)

    assert SENSITIVE not in service.session_labels(session, AGENT)


def test_taint_then_restricts_writes(service, session):
    service.report_outcome(allow(service, session, GET_SECRET), AGENT, succeeded=True)

    verdict, decision_id = service.decide_request(session, POST_ISSUE, AGENT)

    assert verdict.reason == Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    assert decision_id is None


def test_branch_outcome_taints_branch_only(service, session):
    b1, b2 = service.fork(session, AGENT, 2)

    service.report_outcome(allow(service, b1, GET_SECRET), AGENT, succeeded=True)

    assert SENSITIVE in service.branch_labels(b1, AGENT)
    assert SENSITIVE not in service.branch_labels(b2, AGENT)
    assert SENSITIVE not in service.session_labels(session, AGENT)


def test_branch_taint_reaches_session_on_commit(service, session):
    (b,) = service.fork(session, AGENT, 1)
    service.report_outcome(allow(service, b, GET_SECRET), AGENT, succeeded=True)

    service.commit(b, AGENT)

    assert SENSITIVE in service.session_labels(session, AGENT)


def test_outcome_can_be_reported_only_once(service, session):
    decision_id = allow(service, session, GET_PUBLIC)
    service.report_outcome(decision_id, AGENT, succeeded=True)

    with pytest.raises(DecisionNotFoundError):
        service.report_outcome(decision_id, AGENT, succeeded=True)


def test_unknown_decision_id_is_refused(service):
    with pytest.raises(DecisionNotFoundError):
        service.report_outcome(str(uuid.uuid4()), AGENT, succeeded=True)


def test_outcome_for_denied_request_cannot_be_reported(service, session):
    # A denied request has no decision_id; guessing one must not work.
    service.decide_request(session, DELETE_FILE, AGENT)

    with pytest.raises(DecisionNotFoundError):
        service.report_outcome(str(uuid.uuid4()), AGENT, succeeded=True)


def test_other_agent_cannot_report_my_outcome(service, session):
    decision_id = allow(service, session, GET_SECRET)

    with pytest.raises(BranchAccessDeniedError):
        service.report_outcome(decision_id, OTHER, succeeded=False)

    # ...and the decision is still mine to report.
    service.report_outcome(decision_id, AGENT, succeeded=True)
    assert SENSITIVE in service.session_labels(session, AGENT)


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_succeeded_must_be_a_bool(service, session, value):
    decision_id = allow(service, session, GET_PUBLIC)

    with pytest.raises(ValueError):
        service.report_outcome(decision_id, AGENT, succeeded=value)


def test_outcome_applies_to_the_decided_action_only(service, session):
    # The outcome is tied to what was decided, not to anything the reporter
    # claims: reporting success for a public read never taints.
    decision_id = allow(service, session, GET_PUBLIC)

    service.report_outcome(decision_id, AGENT, succeeded=True)

    assert SENSITIVE not in service.session_labels(session, AGENT)


# --------------------------------------------------------------------------
# Pending outcomes block fork and commit (fail closed)
# --------------------------------------------------------------------------

def test_branch_with_pending_outcome_cannot_be_committed(service, session):
    (b,) = service.fork(session, AGENT, 1)
    decision_id = allow(service, b, GET_SECRET)

    with pytest.raises(BranchStateError):
        service.commit(b, AGENT)

    service.report_outcome(decision_id, AGENT, succeeded=True)
    service.commit(b, AGENT)
    assert SENSITIVE in service.session_labels(session, AGENT)


def test_session_with_pending_outcome_cannot_be_forked(service, session):
    allow(service, session, GET_SECRET)

    with pytest.raises(BranchStateError):
        service.fork(session, AGENT, 2)


def test_branch_with_pending_outcome_cannot_be_forked(service, session):
    (b,) = service.fork(session, AGENT, 1)
    allow(service, b, GET_SECRET)

    with pytest.raises(BranchStateError):
        service.fork(b, AGENT, 2)


def test_pending_in_sibling_does_not_block_commit(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    allow(service, b2, GET_SECRET)          # the loser never reports

    service.commit(b1, AGENT)

    assert SENSITIVE not in service.session_labels(session, AGENT)


def test_discard_drops_pending_decisions(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    decision_id = allow(service, b1, GET_SECRET)

    service.discard(b1, AGENT)

    with pytest.raises(DecisionNotFoundError):
        service.report_outcome(decision_id, AGENT, succeeded=True)


def test_losing_branch_pending_dropped_on_commit(service, session):
    b1, b2 = service.fork(session, AGENT, 2)
    decision_id = allow(service, b2, GET_SECRET)

    service.commit(b1, AGENT)

    with pytest.raises(DecisionNotFoundError):
        service.report_outcome(decision_id, AGENT, succeeded=True)


def test_close_session_drops_pending_decisions(service, session):
    decision_id = allow(service, session, GET_SECRET)
    service.close_session(session, AGENT)

    with pytest.raises(DecisionNotFoundError):
        service.report_outcome(decision_id, AGENT, succeeded=True)


def test_close_session_drops_branch_pending_decisions(service, session):
    (b,) = service.fork(session, AGENT, 1)
    decision_id = allow(service, b, GET_SECRET)

    service.close_session(session, AGENT)

    with pytest.raises(DecisionNotFoundError):
        service.report_outcome(decision_id, AGENT, succeeded=True)


# --------------------------------------------------------------------------
# End to end, as the proxy will use it
# --------------------------------------------------------------------------

def test_proxy_flow_five_branches(service, session):
    branches = service.fork(session, AGENT, 5)

    for n, b in enumerate(branches):
        # every branch reads, then tries to open an issue
        service.report_outcome(allow(service, b, GET_PUBLIC), AGENT, succeeded=True)
        issue = http_action("post", "api.example.com", "/issues", f'{{"n": {n}}}')
        verdict, _ = service.decide_request(b, issue, AGENT)
        assert verdict.decision == Decision.HOLD

    released = service.commit(branches[4], AGENT)

    assert released == [http_action("post", "api.example.com", "/issues", '{"n": 4}')]