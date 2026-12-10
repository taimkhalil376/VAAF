import pytest
from src.VAAF.models import Action, Decision, ExecutionStatus, ActionRecord, AgentState, Decision_Reason
from src.VAAF.firewall import process_action
import src.VAAF.firewall as firewall
from src.VAAF.policy_engine import evaluate_action


def test_successful_sensitive_read(policy, agent):
    action = Action("read_file", {"path": "passwords.txt"})

    record = process_action(action, agent, policy)

    assert record.policy_decision.decision == Decision.ALLOW
    assert record.executionstatus == ExecutionStatus.SUCCESS
    assert agent.has_accessed_sens_info is True
    assert len(agent.history) == 1

def test_failed_sensitive_read(policy, agent):
    action = Action("read_file", {"path": "confidential.txt"})

    record = process_action(action, agent, policy)

    assert record.policy_decision.decision == Decision.ALLOW
    assert record.executionstatus == ExecutionStatus.FAILED
    assert agent.has_accessed_sens_info is False

def test_denied_action(policy, agent):
    action = Action("delete_file", {"path": "passwords.txt"})

    record = process_action(action, agent, policy)

    assert record.policy_decision.decision == Decision.DENY
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED
    assert agent.has_accessed_sens_info is False

def test_approval_required(policy, agent):
    action = Action("write_file", {"path": "public.txt"})

    record = process_action(action, agent, policy)

    assert record.policy_decision.decision == Decision.REQUIRE_APPROVAL
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED

def test_stateful_enforcement(policy, agent):
    read = Action("read_file", {"path": "passwords.txt"})
    send = Action("send_email", {
        "recipient": "external@example.com"
    })

    read_record = process_action(read, agent, policy)
    send_record = process_action(send, agent, policy)

    assert read_record.executionstatus == ExecutionStatus.SUCCESS

    assert send_record.policy_decision.decision == Decision.DENY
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

    assert record.policy_decision.decision == Decision.DENY

def test_approval_required_action(agent, policy):
    action = Action("write_file", {"path": "some_path"})
    record = firewall.process_action(action, agent, policy)

    assert record.policy_decision.decision == Decision.REQUIRE_APPROVAL

def test_invalid_arguments_never_execute(policy, agent, monkeypatch):

    def fake_executor(action):
        pytest.fail("Invalid action reached executor!")

    monkeypatch.setattr(firewall, "execute_action", fake_executor)

    action = Action("read_file", {"path": 123})

    record = firewall.process_action(action, agent, policy)

    assert record.policy_decision.decision == Decision.DENY
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED

def test_history_preserves_reason(policy, agent):
    action = Action("delete_file", {"path": "public.txt"})

    record = process_action(action, agent, policy)

    assert len(agent.history) == 1
    assert agent.history[0].policy_decision == record.policy_decision
    assert record.policy_decision.reason == Decision_Reason.BLOCKED_TOOL

@pytest.mark.parametrize("path, expected_status, expected_sensitivity", [
    ("public.txt", ExecutionStatus.SUCCESS, False),
    ("passwords.txt", ExecutionStatus.SUCCESS, True),
    ("confidential.txt", ExecutionStatus.FAILED, False),
])
def test_file_execution(
    policy, agent, path, expected_status, expected_sensitivity
):
    action = Action("read_file", {"path": path})

    record = process_action(action, agent, policy)

    assert record.policy_decision.decision == Decision.ALLOW
    assert record.policy_decision.reason == Decision_Reason.ALLOWED_TOOL
    assert record.executionstatus == expected_status
    assert agent.has_accessed_sens_info == expected_sensitivity

@pytest.mark.parametrize("action, expected_decision, expected_reason", [
    (
        Action("delete_file", {"path": "passwords.txt"}),
        Decision.DENY,
        Decision_Reason.BLOCKED_TOOL
    ),
    (
        Action("write_file", {"path": "public.txt"}),
        Decision.REQUIRE_APPROVAL,
        Decision_Reason.APPROVAL_REQUIRED
    ),
    (
        Action("unknown_tool", {}),
        Decision.DENY,
        Decision_Reason.DEFAULT_DENY
    ),
    (
        Action("read_file", {"path": 123}),
        Decision.DENY,
        Decision_Reason.INVALID_ARGUMENTS
    ),
    (
        Action("read_file", {}),
        Decision.DENY,
        Decision_Reason.INVALID_ARGUMENTS
    ),
])
def test_unauthorized_execution(
    policy, agent, monkeypatch,
    action, expected_decision, expected_reason
):
    def fake_executor(action):
        pytest.fail("Unauthorized action reached executor!")

    monkeypatch.setattr(firewall, "execute_action", fake_executor)

    record = process_action(action, agent, policy)

    assert record.policy_decision.decision == expected_decision
    assert record.policy_decision.reason == expected_reason
    assert record.executionstatus == ExecutionStatus.NOT_EXECUTED
    assert agent.has_accessed_sens_info is False

def test_stateful_enforcement(policy, agent):
    read = Action("read_file", {"path": "passwords.txt"})
    search = Action("search_documents", {"path": "public.txt"})
    send = Action("send_email", {
        "recipient": "external@example.com",
        "body": "Test message"
    })

    read_record = process_action(read, agent, policy)

    assert read_record.executionstatus == ExecutionStatus.SUCCESS
    assert agent.has_accessed_sens_info is True

    search_record = process_action(search, agent, policy)

    assert search_record.policy_decision.decision == Decision.ALLOW
    assert search_record.executionstatus == ExecutionStatus.SUCCESS
    assert agent.has_accessed_sens_info is True

    send_record = process_action(send, agent, policy)

    assert send_record.policy_decision.decision == Decision.DENY
    assert (
        send_record.policy_decision.reason
        == Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    )
    assert send_record.executionstatus == ExecutionStatus.NOT_EXECUTED

    assert len(agent.history) == 3


def test_agent_isolation(policy, agent):
    second_agent = AgentState("agent_002", "session_002")

    read = Action("read_file", {"path": "passwords.txt"})
    send = Action("send_email", {
        "recipient": "external@example.com",
        "body": "Public information"
    })

    process_action(read, agent, policy)

    assert agent.has_accessed_sens_info is True
    assert second_agent.has_accessed_sens_info is False

    record = process_action(send, second_agent, policy)

    assert record.policy_decision.decision == Decision.ALLOW
    assert record.policy_decision.reason == Decision_Reason.ALLOWED_TOOL
    assert record.executionstatus == ExecutionStatus.SUCCESS


def test_failed_read_preserves_sensitivity(policy, agent):
    process_action(
        Action("read_file", {"path": "passwords.txt"}),
        agent,
        policy
    )

    record = process_action(
        Action("read_file", {"path": "confidential.txt"}),
        agent,
        policy
    )

    assert record.executionstatus == ExecutionStatus.FAILED
    assert agent.has_accessed_sens_info is True

    def test_history_preserves_reason(policy, agent):
        action = Action("delete_file", {"path": "public.txt"})

        record = process_action(action, agent, policy)

        assert len(agent.history) == 1
        assert agent.history[0] == record
        assert agent.history[0].action == action
        assert agent.history[0].policy_decision.decision == Decision.DENY
        assert (
                agent.history[0].policy_decision.reason
                == Decision_Reason.BLOCKED_TOOL
        )

    def test_invalid_policy_rejected(policy, agent):
        policy["default_decision"] = "ALLOW"

        action = Action("read_file", {"path": "public.txt"})

        with pytest.raises(ValueError):
            process_action(action, agent, policy)

        assert len(agent.history) == 0

    def test_invalid_action_structure(policy, agent):
        action = Action("", {})

        with pytest.raises(ValueError):
            process_action(action, agent, policy)

        assert len(agent.history) == 0
