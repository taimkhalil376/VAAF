import json
import pytest

from uuid import UUID

import src.VAAF.service as service_module
from src.VAAF.exception import SessionNotFound

from src.VAAF.service import FirewallService
from src.VAAF.audit import AuditLogger
from src.VAAF.models import (
    Action,
    ActionRecord,
    Decision,
    Decision_Reason,
    ExecutionStatus,
    AuditStatus
)
import src.VAAF.firewall as firewall_module



def sensitive_read():
    return Action("read_file", {"path": "passwords.txt"})


def email_action():
    return Action("send_email", {
        "recipient": "external@example.com",
        "body": "Hello"
    })


@pytest.fixture
def service(policy):
    return FirewallService(policy)


def test_service_initialization(policy):
    service = FirewallService(policy)

    assert isinstance(service, FirewallService)


def test_invalid_policy_rejection():
    with pytest.raises(ValueError):
        FirewallService({})


def test_policy_isolation(policy):
    service = FirewallService(policy)
    session_id = service.create_session("agent1")
    agent_id = "agent1"

    # Modify the original policy after initialization.
    policy["allowed_tools"].remove("read_file")
    policy["restricted_after_sensitive_access"].clear()

    read = Action("read_file", {"path": "passwords.txt"})

    send = Action("send_email", {
        "recipient": "external@example.com",
        "body": "Hello"
    })

    read_record = service.submit_action(session_id, read, agent_id)
    send_record = service.submit_action(session_id, send, agent_id)

    assert read_record.executionstatus == ExecutionStatus.SUCCESS
    assert send_record.policy_decision.decision == Decision.DENY
    assert send_record.policy_decision.reason == (
        Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    )


def test_create_session(service):
    session_id = service.create_session("agent1")

    assert isinstance(session_id, str)
    assert UUID(session_id).version == 4


def test_successful_action_submission(service):
    session_id = service.create_session("agent1")
    action = Action("read_file", {"path": "public.txt"})
    agent_id = "agent1"

    record = service.submit_action(session_id, action, agent_id)

    assert isinstance(record, ActionRecord)
    assert record.policy_decision.decision == Decision.ALLOW
    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert record.audit_status == AuditStatus.NOT_ATTEMPTED


def test_stateful_enforcement(service):
    session_id = service.create_session("agent1")

    send = Action("send_email", {
        "recipient": "external@example.com",
        "body": "Hello"
    })


    read = Action("read_file", {"path": "passwords.txt"})
    agent_id = "agent1"

    before = service.submit_action(session_id, send, agent_id)
    sensitive = service.submit_action(session_id, read,agent_id)
    after = service.submit_action(session_id, send,agent_id)

    assert before.executionstatus == ExecutionStatus.SUCCESS
    assert sensitive.executionstatus == ExecutionStatus.SUCCESS

    assert after.policy_decision.decision == Decision.DENY
    assert after.policy_decision.reason == (
        Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    )
    assert after.executionstatus == ExecutionStatus.NOT_EXECUTED


@pytest.mark.parametrize("second_agent, expected_decision", [
    ("agent1", Decision.DENY),
    ("agent2", Decision.ALLOW),
])
def test_session_isolation(
    service, second_agent, expected_decision
):
    session1 = service.create_session("agent1")
    session2 = service.create_session(second_agent)

    read = Action("read_file", {"path": "passwords.txt"})

    send = Action("send_email", {
        "recipient": "external@example.com",
        "body": "Hello"
    })

    sensitive = service.submit_action(session1, read, "agent1")

    record1 = service.submit_action(session1, send, "agent1")
    record2 = service.submit_action(session2, send, second_agent)

    assert sensitive.executionstatus == ExecutionStatus.SUCCESS
    assert record1.policy_decision.decision == Decision.DENY
    assert record2.policy_decision.decision == expected_decision

    if expected_decision == Decision.DENY:
        assert record2.executionstatus == ExecutionStatus.NOT_EXECUTED
        assert record2.policy_decision.reason == (
            Decision_Reason.SENSITIVE_SESSION_RESTRICTION
        )
    else:
        assert record2.executionstatus == ExecutionStatus.SUCCESS

def test_unknown_session_rejection(service, monkeypatch):
    def unexpected_processing(*args, **kwargs):
        pytest.fail("Unknown session reached the firewall")

    monkeypatch.setattr(
        service_module,
        "process_action",
        unexpected_processing
    )

    action = Action("read_file", {"path": "public.txt"})
    agent_id = "agent1"
    with pytest.raises(SessionNotFound):
        service.submit_action("unknown-session", action, agent_id)


def test_closed_session_rejection(service, monkeypatch):
    session_id = service.create_session("agent1")
    agent_id = "agent1"

    service.close_session(session_id, agent_id)

    def unexpected_processing(*args, **kwargs):
        pytest.fail("Closed session reached the firewall")

    monkeypatch.setattr(
        service_module,
        "process_action",
        unexpected_processing
    )

    action = Action("read_file", {"path": "public.txt"})

    with pytest.raises(SessionNotFound):
        service.submit_action(session_id, action, agent_id)


def test_audit_logging_through_service(tmp_path, policy):
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    agent_id = "agent1"

    service = FirewallService(policy, logger)
    session_id = service.create_session("agent1")

    action = Action("read_file", {"path": "passwords.txt"})

    record = service.submit_action(session_id, action, agent_id)

    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert record.audit_status == AuditStatus.SUCCESS

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]

    assert len(events) == 1

    event = events[0]

    assert event["agent_id"] == "agent1"
    assert event["session_id"] == session_id
    assert event["tool"] == "read_file"
    assert event["decision"] == "ALLOW"
    assert event["execution_status"] == "SUCCESS"
    assert event["sensitive_state_before"] is False
    assert event["sensitive_state_after"] is True

def test_unauthorized_action_submission(service, monkeypatch):
    session_id = service.create_session("agent1")

    def unexpected_processing(*args, **kwargs):
        pytest.fail("Unauthorized action reached firewall")

    monkeypatch.setattr(
        service_module,
        "process_action",
        unexpected_processing
    )

    action = Action("read_file", {"path": "public.txt"})

    with pytest.raises(PermissionError):
        service.submit_action(agent_id="agent2", session_id=session_id, action=action)


def test_unauthorized_session_closure(service):
    session_id = service.create_session("agent1")

    with pytest.raises(PermissionError):
        service.close_session(agent_id="agent2", session_id=session_id)

    # Verify that the legitimate owner can still use the session.
    action = Action("read_file", {"path": "public.txt"})

    record = service.submit_action(agent_id="agent1", session_id=session_id, action=action)

    assert record.executionstatus == ExecutionStatus.SUCCESS


def test_authorized_session_closure(service):
    session_id = service.create_session("agent1")

    service.close_session(agent_id="agent1", session_id=session_id)

    with pytest.raises(SessionNotFound):
        service.submit_action(
            agent_id="agent1",
            session_id=session_id,
            action=Action("read_file", {"path": "public.txt"})
        )
def test_new_session_cannot_bypass_restrictions(service):
    session1 = service.create_session("agent1")

    read = service.submit_action(
        session1, sensitive_read(), "agent1"
    )

    assert read.executionstatus == ExecutionStatus.SUCCESS

    session2 = service.create_session("agent1")

    record = service.submit_action(
        session2, email_action(), "agent1"
    )

    assert record.policy_decision.decision == Decision.DENY
    assert record.policy_decision.reason == (
        Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    )
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED

def test_session_reset_cannot_bypass_restrictions(service):
    session1 = service.create_session("agent1")
    session2 = service.create_session("agent1")

    read = service.submit_action(
        session1, sensitive_read(), "agent1"
    )

    assert read.executionstatus == ExecutionStatus.SUCCESS

    service.close_session(session1, "agent1")
    service.close_session(session2, "agent1")

    new_session = service.create_session("agent1")

    record = service.submit_action(
        new_session, email_action(), "agent1"
    )

    assert record.policy_decision.decision == Decision.DENY
    assert record.policy_decision.reason == (
        Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    )
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED
def test_audit_failure_preserves_agent_sensitivity(
    tmp_path, policy
):
    logger = AuditLogger(
        tmp_path / "missing_directory" / "audit.jsonl"
    )

    service = FirewallService(policy, logger)

    session1 = service.create_session("agent1")

    record = service.submit_action(
        session1, sensitive_read(), "agent1"
    )

    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert record.audit_status == AuditStatus.FAILED

    session2 = service.create_session("agent1")

    result = service.submit_action(
        session2, email_action(), "agent1"
    )

    assert result.policy_decision.decision == Decision.DENY
    assert result.policy_decision.reason == (
        Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    )
    assert result.executionstatus == ExecutionStatus.NOT_EXECUTED

def test_exception_preserves_agent_sensitivity(
    service, monkeypatch
):
    session1 = service.create_session("agent1")

    original_process_action = service_module.process_action

    def failing_process_action(*args, **kwargs):
        record = original_process_action(*args, **kwargs)

        assert record.executionstatus == ExecutionStatus.SUCCESS

        raise RuntimeError("Unexpected internal failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            service_module,
            "process_action",
            failing_process_action
        )

        with pytest.raises(
            RuntimeError, match="Unexpected internal failure"
        ):
            service.submit_action(
                session1, sensitive_read(), "agent1"
            )

    session2 = service.create_session("agent1")

    record = service.submit_action(
        session2, email_action(), "agent1"
    )

    assert record.policy_decision.decision == Decision.DENY
    assert record.policy_decision.reason == (
        Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    )
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED
def test_action_executes_exactly_once(
    tmp_path, policy, monkeypatch
):
    log_path = tmp_path / "audit.jsonl"

    service = FirewallService(policy, AuditLogger(log_path))

    session_id = service.create_session("agent1")

    calls = []

    original_executor = firewall_module.execute_action

    def counting_executor(action):
        calls.append(action)
        return original_executor(action)

    monkeypatch.setattr(
        firewall_module,
        "execute_action",
        counting_executor
    )

    action = email_action()

    record = service.submit_action(
        session_id, action, "agent1"
    )

    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert len(calls) == 1

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(events) == 1