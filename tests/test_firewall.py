import pytest
from src.VAAF.models import Action, Decision, ExecutionStatus, ActionRecord, AgentState
from src.VAAF.firewall import process_action
import src.VAAF.firewall as firewall


def test_successful_sensitive_read(policy, agent):
    action = Action("read_file", {"path": "passwords.txt"})

    record = process_action(action, agent, policy)

    assert record.decision == Decision.ALLOW
    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert agent.has_accessed_sens_info is True
    assert len(agent.history) == 1

def test_failed_sensitive_read(policy, agent):
    action = Action("read_file", {"path": "confidential.txt"})

    record = process_action(action, agent, policy)

    assert record.decision == Decision.ALLOW
    assert record.executionstatus == ExecutionStatus.FAILED
    assert agent.has_accessed_sens_info is False

def test_denied_action(policy, agent):
    action = Action("delete_file", {"path": "passwords.txt"})

    record = process_action(action, agent, policy)

    assert record.decision == Decision.DENY
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED
    assert agent.has_accessed_sens_info is False

def test_approval_required(policy, agent):
    action = Action("write_file", {"path": "public.txt"})

    record = process_action(action, agent, policy)

    assert record.decision == Decision.REQUIRE_APPROVAL
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED

def test_stateful_enforcement(policy, agent):
    read = Action("read_file", {"path": "passwords.txt"})
    send = Action("send_email", {
        "recipient": "external@example.com"
    })

    read_record = process_action(read, agent, policy)
    send_record = process_action(send, agent, policy)

    assert read_record.executionstatus == ExecutionStatus.SUCCESS

    assert send_record.decision == Decision.DENY
    assert send_record.executionstatus == ExecutionStatus.NOT_EXECUTED

    assert agent.has_accessed_sens_info is True
    assert len(agent.history) == 2

def test_denied_action_never_executes(policy, agent, monkeypatch):

    def fake_executor(action):
        pytest.fail("A denied action reached the executor!")

    monkeypatch.setattr(
        firewall,
        "execute_action",
        fake_executor
    )

    action = Action("delete_file", {"path": "passwords.txt"})

    record = firewall.process_action(action, agent, policy)

    assert record.decision == Decision.DENY

def test_approval_required_action(agent, policy):
    action = Action("write_file", {"path": "some_path"})
    record = firewall.process_action(action, agent, policy)

    assert record.decision == Decision.REQUIRE_APPROVAL

def test_invalid_arguments_never_execute(policy, agent, monkeypatch):

    def fake_executor(action):
        pytest.fail("Invalid action reached executor!")

    monkeypatch.setattr(firewall, "execute_action", fake_executor)

    action = Action("read_file", {"path": 123})

    record = firewall.process_action(action, agent, policy)

    assert record.decision == Decision.DENY
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED