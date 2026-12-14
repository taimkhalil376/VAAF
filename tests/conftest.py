import pytest

from src.VAAF.models import AgentState


@pytest.fixture
def policy():
    return {
        "allowed_tools": [
            "read_file",
            "search_documents",
            "send_email"
        ],
        "blocked_tools": [
            "delete_file",
            "execute_command"
        ],
        "approval_required": [
            "write_file"
        ],
        "sensitive_arg": [
            "passwords.txt",
            "confidential.txt"
        ],
        "restricted_after_sensitive_access": [
            "send_email",
            "write_file"
        ],
        "default_decision": "DENY",
        "argument_rules": {},
        "effectful_tools": [],

    }


@pytest.fixture
def agent():
    return AgentState("agent_001", "session_001")