import json
import pytest

from datetime import datetime, timedelta
from uuid import UUID

import src.VAAF.firewall as firewall

from src.VAAF.audit import AuditLogger
from src.VAAF.firewall import process_action
from src.VAAF.models import Action, ExecutionStatus, AuditStatus, Decision


@pytest.fixture
def audit_logger(tmp_path):
    return AuditLogger(tmp_path / "audit.jsonl")


def read_events(logger):
    with open(logger.path, "r", encoding="utf-8") as file:
        return [json.loads(line) for line in file]


def test_audit_file_creation(tmp_path, policy, agent, audit_logger):
    action = Action("read_file", {"path": "public.txt"})

    process_action(action, agent, policy, audit_logger)

    assert (tmp_path / "audit.jsonl").exists()

    events = read_events(audit_logger)

    assert len(events) == 1
    assert events[0]["tool"] == "read_file"
    assert events[0]["decision"] == "ALLOW"
    assert events[0]["reason"] == "ALLOWED_TOOL"
    assert events[0]["execution_status"] == "SUCCESS"
    assert events[0]["agent_id"] == agent.agent_id
    assert events[0]["session_id"] == agent.session_id


def test_events_are_appended(policy, agent, audit_logger):
    read = Action("read_file", {"path": "public.txt"})
    delete = Action("delete_file", {"path": "public.txt"})

    process_action(read, agent, policy, audit_logger)
    process_action(delete, agent, policy, audit_logger)

    events = read_events(audit_logger)

    assert len(events) == 2
    assert events[0]["tool"] == "read_file"
    assert events[1]["tool"] == "delete_file"


def test_unique_action_ids(policy, agent, audit_logger):
    action = Action("read_file", {"path": "public.txt"})

    for _ in range(5):
        process_action(action, agent, policy, audit_logger)

    events = read_events(audit_logger)

    action_ids = [event["action_id"] for event in events]

    assert len(action_ids) == 5
    assert len(set(action_ids)) == 5

    for action_id in action_ids:
        assert UUID(action_id).version == 4


def test_timestamp_is_utc(policy, agent, audit_logger):
    action = Action("read_file", {"path": "public.txt"})

    process_action(action, agent, policy, audit_logger)

    event = read_events(audit_logger)[0]

    timestamp = datetime.fromisoformat(event["timestamp"])

    assert timestamp.tzinfo is not None
    assert timestamp.utcoffset() == timedelta(0)


@pytest.mark.parametrize("action, decision, reason", [
    (
        Action("delete_file", {"path": "public.txt"}),
        "DENY",
        "BLOCKED_TOOL"
    ),
    (
        Action("unknown_tool", {}),
        "DENY",
        "DEFAULT_DENY"
    ),
    (
        Action("read_file", {"path": 123}),
        "DENY",
        "INVALID_ARGUMENTS"
    ),
    (
        Action("write_file", {"path": "public.txt"}),
        "REQUIRE_APPROVAL",
        "APPROVAL_REQUIRED"
    ),
])
def test_unexecuted_actions_are_logged(
    policy, agent, audit_logger, action, decision, reason
):
    process_action(action, agent, policy, audit_logger)

    event = read_events(audit_logger)[0]

    assert event["decision"] == decision
    assert event["reason"] == reason
    assert event["execution_status"] == "NOT_EXECUTED"


def test_failed_execution_is_logged(policy, agent, audit_logger):
    action = Action("read_file", {"path": "confidential.txt"})

    process_action(action, agent, policy, audit_logger)

    event = read_events(audit_logger)[0]

    assert event["decision"] == "ALLOW"
    assert event["reason"] == "ALLOWED_TOOL"
    assert event["execution_status"] == "FAILED"
    assert event["sensitive_state_before"] is False
    assert event["sensitive_state_after"] is False


def test_sensitive_state_transition(policy, agent, audit_logger):
    action = Action("read_file", {"path": "passwords.txt"})

    process_action(action, agent, policy, audit_logger)

    event = read_events(audit_logger)[0]

    assert event["sensitive_state_before"] is False
    assert event["sensitive_state_after"] is True


def test_sensitive_session_denial_is_logged(
    policy, agent, audit_logger
):
    read = Action("read_file", {"path": "passwords.txt"})

    send = Action("send_email", {
        "recipient": "external@example.com",
        "body": "Sensitive information"
    })

    process_action(read, agent, policy, audit_logger)
    process_action(send, agent, policy, audit_logger)

    events = read_events(audit_logger)

    assert len(events) == 2

    event = events[1]

    assert event["tool"] == "send_email"
    assert event["decision"] == "DENY"
    assert event["reason"] == "SENSITIVE_SESSION_RESTRICTION"
    assert event["execution_status"] == "NOT_EXECUTED"
    assert event["sensitive_state_before"] is True
    assert event["sensitive_state_after"] is True


def test_sensitive_data_is_not_logged(
    policy, agent, audit_logger, monkeypatch
):
    private_argument = "SECRET_ARGUMENT_123"
    private_result = "SECRET_RESULT_456"

    def fake_executor(action):
        return private_result

    monkeypatch.setattr(
        firewall, "execute_action", fake_executor
    )

    action = Action("read_file", {"path": private_argument})

    record = process_action(action, agent, policy, audit_logger)

    assert record.executionstatus == ExecutionStatus.SUCCESS

    with open(audit_logger.path, "r", encoding="utf-8") as file:
        content = file.read()

    assert private_argument not in content
    assert private_result not in content

    event = json.loads(content)

    assert "arguments" not in event
    assert "result" not in event


def test_audit_event_schema(policy, agent, audit_logger):
    action = Action("read_file", {"path": "public.txt"})

    process_action(action, agent, policy, audit_logger)

    event = read_events(audit_logger)[0]

    expected_keys = {
        "action_id",
        "timestamp",
        "agent_id",
        "session_id",
        "tool",
        "decision",
        "reason",
        "execution_status",
        "sensitive_state_before",
        "sensitive_state_after"
    }

    assert set(event.keys()) == expected_keys


def test_firewall_without_logger(
    tmp_path, policy, agent, monkeypatch
):
    monkeypatch.chdir(tmp_path)

    def unexpected_audit_event(*args, **kwargs):
        pytest.fail("Audit event created without a logger")

    monkeypatch.setattr(
        firewall,
        "create_audit_event",
        unexpected_audit_event
    )

    action = Action("read_file", {"path": "public.txt"})

    record = process_action(action, agent, policy)

    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert not (tmp_path / "audit.jsonl").exists()



def test_audit_failure_preserves_execution(
    tmp_path, policy, agent
):
    logger = AuditLogger(
        tmp_path / "nonexistent_directory" / "audit.jsonl"
    )

    action = Action("read_file", {"path": "passwords.txt"})

    record = process_action(action, agent, policy, logger)

    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert record.audit_status == AuditStatus.FAILED
    assert agent.has_accessed_sens_info is True
    assert len(agent.history) == 1
    assert agent.history[0].audit_status == AuditStatus.FAILED

def test_successful_audit_status(policy, agent, audit_logger):
    action = Action("read_file", {"path": "public.txt"})

    record = process_action(action, agent, policy, audit_logger)

    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert record.audit_status == AuditStatus.SUCCESS


def test_denied_action_with_audit_failure(tmp_path, policy, agent):
    logger = AuditLogger(tmp_path / "missing" / "audit.jsonl")
    action = Action("delete_file", {"path": "public.txt"})

    record = process_action(action, agent, policy, logger)

    assert record.policy_decision.decision == Decision.DENY
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED
    assert record.audit_status == AuditStatus.FAILED


def test_failed_execution_with_successful_audit(
    policy, agent, audit_logger
):
    action = Action("read_file", {"path": "confidential.txt"})

    record = process_action(action, agent, policy, audit_logger)

    assert record.executionstatus == ExecutionStatus.FAILED
    assert record.audit_status == AuditStatus.SUCCESS


def test_audit_status_without_logger(policy, agent):
    action = Action("read_file", {"path": "public.txt"})

    record = process_action(action, agent, policy)

    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert record.audit_status == AuditStatus.NOT_ATTEMPTED

@pytest.mark.parametrize("action", [
    None,
    "read_file",
    Action("", {}),
    Action(123, {}),
    Action("read_file", []),
    Action("read_file", {123: "public.txt"}),
])
def test_malformed_action_auditing(
    action, policy, agent, audit_logger, monkeypatch
):
    def unexpected_execution(*args, **kwargs):
        pytest.fail("Malformed action reached executor")

    monkeypatch.setattr(
        firewall, "execute_action", unexpected_execution
    )

    with pytest.raises(ValueError):
        process_action(action, agent, policy, audit_logger)

    events = read_events(audit_logger)

    assert len(events) == 1

    event = events[0]

    assert event["tool"] == "UNKNOWN"
    assert event["decision"] == "DENY"
    assert event["reason"] == "INVALID_ACTION_STRUCTURE"
    assert event["execution_status"] == "NOT_EXECUTED"
    assert event["agent_id"] == agent.agent_id
    assert event["session_id"] == agent.session_id
    assert event["sensitive_state_before"] is False
    assert event["sensitive_state_after"] is False

    assert len(agent.history) == 0
    assert agent.has_accessed_sens_info is False

def test_malformed_action_with_audit_failure(
    tmp_path, policy, agent
):
    logger = AuditLogger(tmp_path / "missing" / "audit.jsonl")

    with pytest.raises(ValueError, match="audit logging failed"):
        process_action(None, agent, policy, logger)

    assert len(agent.history) == 0
    assert agent.has_accessed_sens_info is False
def test_malformed_action_without_logger(
    tmp_path, policy, agent, monkeypatch
):
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ValueError):
        process_action(None, agent, policy)

    assert not (tmp_path / "audit.jsonl").exists()
    assert len(agent.history) == 0

def test_malformed_action_preserves_sensitive_state(
    policy, agent, audit_logger
):
    process_action(
        Action("read_file", {"path": "passwords.txt"}),
        agent,
        policy,
        audit_logger
    )

    with pytest.raises(ValueError):
        process_action(None, agent, policy, audit_logger)

    events = read_events(audit_logger)

    assert len(events) == 2
    assert events[1]["sensitive_state_before"] is True
    assert events[1]["sensitive_state_after"] is True

    assert agent.has_accessed_sens_info is True
    assert len(agent.history) == 1
def test_malformed_input_is_not_logged(
    policy, agent, audit_logger
):
    secret = "PRIVATE_MALFORMED_INPUT_123"

    action = Action("", {"path": secret})

    with pytest.raises(ValueError):
        process_action(action, agent, policy, audit_logger)

    with open(audit_logger.path, "r", encoding="utf-8") as file:
        content = file.read()

    assert secret not in content
    assert json.loads(content)["tool"] == "UNKNOWN"