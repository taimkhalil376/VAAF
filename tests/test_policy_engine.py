import pytest

from src.VAAF.firewall import process_action
from src.VAAF.models import (
    Action,
    AgentState,
    Decision,
    Decision_Reason,
    ExecutionStatus,
)
from src.VAAF.policy_engine import evaluate_action


def test_allowed_action(policy, agent):
    action = Action("read_file", {"path": "public.txt"})

    assert evaluate_action(action, agent, policy).decision == Decision.ALLOW

def test_blocked_action(policy, agent):
    action = Action("delete_file", {"path": "public.txt"})

    assert evaluate_action(action, agent, policy).decision == Decision.DENY

def test_approval_required(policy, agent):
    action = Action("write_file", {"path": "public.txt"})

    assert evaluate_action(action, agent, policy).decision == Decision.REQUIRE_APPROVAL

def test_unknown_action(policy, agent):
    action = Action("unknown_tool", {})

    assert evaluate_action(action, agent, policy).decision == Decision.DENY

def test_sensitive_history(policy, agent):
    read = Action("read_file", {"path": "passwords.txt"})

    send = Action("send_email", {
        "recipient": "external@example.com",
        "body" : "Simulated information"
    })

    assert process_action(read, agent, policy).policy_decision.decision == Decision.ALLOW

    assert process_action(send,agent, policy ).policy_decision.decision == Decision.DENY

def test_denied_sensitive_access(policy, agent):
    action = Action("delete_file", {"path": "passwords.txt"})

    assert evaluate_action(action, agent, policy).decision == Decision.DENY

    safe_action = Action("read_file", {"path": "public.txt"})

    assert evaluate_action(safe_action, agent, policy).decision == Decision.ALLOW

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
    assert record.executionstatus == ExecutionStatus.SUCCESS

def test_history_recording(policy, agent):
    action = Action("read_file", {"path": "public.txt"})

    record = process_action(action, agent, policy)

    assert len(agent.history) == 1
    assert agent.history[0] == record
    assert agent.history[0].action == action
    assert agent.history[0].policy_decision.decision == Decision.ALLOW
    assert agent.history[0].executionstatus == ExecutionStatus.SUCCESS

def test_allowed_tools_after_sensitive_access(policy, agent):
    read = Action("read_file", {"path": "passwords.txt"})
    read2 = Action("search_documents", {"path": "public.txt"})
    send = Action("send_email", {"recipient": "someone@example.com", "body": "simulated information"})

    assert process_action(read, agent, policy).policy_decision.decision == Decision.ALLOW
    assert process_action(read2, agent, policy).policy_decision.decision == Decision.ALLOW
    assert process_action(send, agent, policy).policy_decision.decision == Decision.DENY

def test_restricted_tool_after_denied_sensitive_access(policy, agent):
    delete = Action("delete_file", {"path": "passwords.txt"})
    send = Action("send_email", {"recipient": "someone@example.com", "body": "simulated information"})

    assert evaluate_action(delete, agent, policy).decision == Decision.DENY
    assert evaluate_action(send, agent, policy).decision == Decision.ALLOW

@pytest.mark.parametrize("tool, expected_decision, expected_reason", [
    (
        "read_file",
        Decision.ALLOW,
        Decision_Reason.ALLOWED_TOOL
    ),
    (
        "delete_file",
        Decision.DENY,
        Decision_Reason.BLOCKED_TOOL
    ),
    (
        "unknown_tool",
        Decision.DENY,
        Decision_Reason.DEFAULT_DENY
    ),
    (
        "write_file",
        Decision.REQUIRE_APPROVAL,
        Decision_Reason.APPROVAL_REQUIRED
    ),
])
def test_policy_decisions(
    policy, agent, tool, expected_decision, expected_reason
):
    action = Action(tool, {"path": "public.txt"})

    result = evaluate_action(action, agent, policy)

    assert result.decision == expected_decision
    assert result.reason == expected_reason


def test_sensitive_session_restriction(policy, agent):
    agent.has_accessed_sens_info = True

    action = Action("send_email", {
        "recipient": "external@example.com",
        "body": "Test message"
    })

    result = evaluate_action(action, agent, policy)

    assert result.decision == Decision.DENY
    assert result.reason == Decision_Reason.SENSITIVE_SESSION_RESTRICTION


def test_denial_reason_precedence(policy, agent):
    agent.has_accessed_sens_info = True

    policy["restricted_after_sensitive_access"].append("delete_file")

    action = Action("delete_file", {"path": "public.txt"})

    result = evaluate_action(action, agent, policy)

    assert result.decision == Decision.DENY
    assert result.reason == Decision_Reason.BLOCKED_TOOL


def test_evaluation_does_not_modify_state(policy, agent):
    action = Action("read_file", {"path": "passwords.txt"})

    result = evaluate_action(action, agent, policy)

    assert result.decision == Decision.ALLOW
    assert agent.has_accessed_sens_info is False
    assert len(agent.history) == 0