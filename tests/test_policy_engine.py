import pytest
from src.VAAF.models import AgentState, Decision, Action, ExecutionStatus
from src.VAAF.policy_engine import evaluate_action
from src.VAAF.firewall import process_action

@pytest.fixture
def policy():
    return {
        "allowed_tools" : ["read_file", "send_email", "search_documents"],
        "blocked_tools" : ["delete_file"],
        "approval_required" : ["write_file"],
        "sensitive_arg" : ["passwords.txt", "confidential.txt"],
        "restricted_after_sensitive_access" : ["send_email","upload_file","http_request","write_file"],
        "default_decision" : "DENY"
    }

@pytest.fixture
def agent():
    return AgentState("agent_001", "session_001")




def test_allowed_action(policy, agent):
    action = Action("read_file", {"path": "public.txt"})

    assert evaluate_action(action, agent, policy) == Decision.ALLOW

def test_blocked_action(policy, agent):
    action = Action("delete_file", {"path": "public.txt"})

    assert evaluate_action(action, agent, policy) == Decision.DENY

def test_approval_required(policy, agent):
    action = Action("write_file", {"path": "public.txt"})

    assert evaluate_action(action, agent, policy) == Decision.REQUIRE_APPROVAL

def test_unknown_action(policy, agent):
    action = Action("unknown_tool", {})

    assert evaluate_action(action, agent, policy) == Decision.DENY

def test_sensitive_history(policy, agent):
    read = Action("read_file", {"path": "passwords.txt"})

    send = Action("send_email", {
        "recipient": "external@example.com",
        "body" : "Simulated information"
    })

    assert process_action(read, agent, policy).decision == Decision.ALLOW

    assert process_action(send,agent, policy ).decision == Decision.DENY

def test_denied_sensitive_access(policy, agent):
    action = Action("delete_file", {"path": "passwords.txt"})

    assert evaluate_action(action, agent, policy) == Decision.DENY

    safe_action = Action("read_file", {"path": "public.txt"})

    assert evaluate_action(safe_action, agent, policy) == Decision.ALLOW

def test_agent_isolation(policy, agent):
    second_agent = AgentState("agent_002", "session_002")

    sensitive_action = Action("read_file", {
        "path": "passwords.txt"
    })

    evaluate_action(sensitive_action, agent, policy)

    safe_action = Action("send_email", {})

    assert evaluate_action(
        safe_action, second_agent, policy
    ) == Decision.ALLOW

def test_history_recording(policy, agent):
    action = Action("read_file", {"path": "public.txt"})

    record = process_action(action, agent, policy)

    assert len(agent.history) == 1
    assert agent.history[0] == record
    assert agent.history[0].action == action
    assert agent.history[0].decision == Decision.ALLOW
    assert agent.history[0].executionstatus == ExecutionStatus.SUCCESS

def test_allowed_tools_after_sensitive_access(policy, agent):
    read = Action("read_file", {"path": "passwords.txt"})
    read2 = Action("search_documents", {"path": "public.txt"})
    send = Action("send_email", {"recipient": "someone@example.com", "body": "simulated information"})

    assert process_action(read, agent, policy).decision == Decision.ALLOW
    assert process_action(read2, agent, policy).decision == Decision.ALLOW
    assert process_action(send, agent, policy).decision == Decision.DENY

def test_restricted_tool_after_denied_sensitive_access(policy, agent):
    delete = Action("delete_file", {"path": "passwords.txt"})
    send = Action("send_email", {"recipient": "someone@example.com", "body": "simulated information"})

    assert evaluate_action(delete, agent, policy) == Decision.DENY
    assert evaluate_action(send, agent, policy) == Decision.ALLOW