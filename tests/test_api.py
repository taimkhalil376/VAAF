"""
API integration tests for VAAF.

These tests talk to the FastAPI app through TestClient, exactly as an external
AI agent would over HTTP. They check that the security properties enforced by
FirewallService still hold once requests go through the HTTP layer:
authentication, session ownership, request validation and the
sensitive-access restriction.

Every test gets a fresh app (via the `client` fixture), so no session or
sensitive-access state leaks from one test to another.
"""

import uuid

import pytest
from fastapi.testclient import TestClient

from src.VAAF.api import create_app
from src.VAAF.service import FirewallService


AGENT_A_TOKEN = "test-token-agent-a"
AGENT_A_ID = "agent_a"

AGENT_B_TOKEN = "test-token-agent-b"
AGENT_B_ID = "agent_b"


EMAIL_DOMAIN_RULES = {"send_email": {"recipient": {"allowed_domains": ["example.com"]}}}


@pytest.fixture
def client(policy):
    policy["argument_rules"] = EMAIL_DOMAIN_RULES
    service = FirewallService(policy)
    app = create_app(
        service,
        {
            AGENT_A_TOKEN: AGENT_A_ID,
            AGENT_B_TOKEN: AGENT_B_ID,
        },
    )
    return TestClient(app)




def auth(token: str) -> dict[str, str]:
    """Build the Authorization header for a bearer token."""
    return {"Authorization": f"Bearer {token}"}


def create_session(client: TestClient, token: str = AGENT_A_TOKEN) -> str:
    """Create a session for the given agent and return its session ID."""
    response = client.post("/sessions", headers=auth(token))
    assert response.status_code == 201
    return response.json()["session_id"]


def submit(client: TestClient, session_id: str, body: dict, token: str = AGENT_A_TOKEN):
    """Submit an action to a session and return the raw response."""
    return client.post(
        f"/sessions/{session_id}/actions",
        json=body,
        headers=auth(token),
    )


# Reusable action bodies
READ_PUBLIC = {"tool": "read_file", "arguments": {"path": "public.txt"}}
READ_SENSITIVE = {"tool": "read_file", "arguments": {"path": "passwords.txt"}}
SEND_EMAIL = {
    "tool": "send_email",
    "arguments": {"recipient": "someone@example.com", "body": "Hello"},
}




def test_health_returns_ok(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_does_not_require_authentication(client):

    response = client.get("/health")

    assert response.status_code == 200




def test_create_session_with_valid_token(client):
    response = client.post("/sessions", headers=auth(AGENT_A_TOKEN))

    assert response.status_code == 201
    body = response.json()
    assert set(body.keys()) == {"session_id"}
    uuid.UUID(body["session_id"])


def test_each_session_gets_a_unique_id(client):
    first = create_session(client)
    second = create_session(client)

    assert first != second


def test_create_session_without_token_is_rejected(client):
    response = client.post("/sessions")

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_create_session_with_unknown_token_is_rejected(client):
    response = client.post("/sessions", headers=auth("not-a-real-token"))

    assert response.status_code == 401


def test_create_session_with_wrong_auth_scheme_is_rejected(client):

    response = client.post(
        "/sessions",
        headers={"Authorization": f"Basic {AGENT_A_TOKEN}"},
    )

    assert response.status_code == 401


def test_agent_id_is_not_accepted_as_token(client):

    response = client.post("/sessions", headers=auth(AGENT_A_ID))

    assert response.status_code == 401


def test_missing_and_invalid_credentials_get_the_same_error(client):

    missing = client.post("/sessions")
    invalid = client.post("/sessions", headers=auth("not-a-real-token"))

    assert missing.status_code == invalid.status_code
    assert missing.json() == invalid.json()




def test_allowed_action_is_executed(client):
    session_id = create_session(client)

    response = submit(client, session_id, READ_PUBLIC)

    assert response.status_code == 200
    assert response.json() == {
        "decision": "ALLOW",
        "reason": "ALLOWED_TOOL",
        "execution_status": "SUCCESS",
        "audit_status": "NOT_ATTEMPTED",
    }


def test_blocked_tool_is_denied_and_not_executed(client):
    session_id = create_session(client)

    response = submit(client, session_id, {"tool": "delete_file", "arguments": {"path": "public.txt"}})

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "DENY"
    assert body["reason"] == "BLOCKED_TOOL"
    assert body["execution_status"] == "NOT_EXECUTED"


def test_unknown_tool_is_denied_by_default(client):
    session_id = create_session(client)

    response = submit(client, session_id, {"tool": "launch_rocket", "arguments": {}})

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "DENY"
    assert body["reason"] == "DEFAULT_DENY"
    assert body["execution_status"] == "NOT_EXECUTED"


def test_approval_required_tool_is_not_executed(client):
    session_id = create_session(client)

    response = submit(client, session_id, {"tool": "write_file", "arguments": {"path": "notes.txt"}})

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "REQUIRE_APPROVAL"
    assert body["reason"] == "APPROVAL_REQUIRED"
    assert body["execution_status"] == "NOT_EXECUTED"


def test_allowed_tool_with_wrong_argument_name_is_denied(client):
    session_id = create_session(client)

    response = submit(client, session_id, {"tool": "read_file", "arguments": {"filename": "public.txt"}})

    body = response.json()
    assert body["decision"] == "DENY"
    assert body["reason"] == "INVALID_ARGUMENTS"
    assert body["execution_status"] == "NOT_EXECUTED"


def test_allowed_tool_with_wrong_argument_type_is_denied(client):
    session_id = create_session(client)

    response = submit(client, session_id, {"tool": "read_file", "arguments": {"path": 123}})

    body = response.json()
    assert body["decision"] == "DENY"
    assert body["reason"] == "INVALID_ARGUMENTS"
    assert body["execution_status"] == "NOT_EXECUTED"


def test_allowed_action_that_fails_reports_failure(client):
    session_id = create_session(client)

    response = submit(client, session_id, {"tool": "read_file", "arguments": {"path": "missing.txt"}})

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "ALLOW"
    assert body["execution_status"] == "FAILED"




def test_submit_action_without_token_is_rejected(client):
    session_id = create_session(client)

    response = client.post(f"/sessions/{session_id}/actions", json=READ_PUBLIC)

    assert response.status_code == 401


def test_submit_action_to_unknown_session_returns_404(client):
    response = submit(client, str(uuid.uuid4()), READ_PUBLIC)

    assert response.status_code == 404


def test_agent_cannot_submit_action_to_another_agents_session(client):
    session_a = create_session(client, AGENT_A_TOKEN)

    response = submit(client, session_a, READ_PUBLIC, token=AGENT_B_TOKEN)

    assert response.status_code == 403


def test_ownership_violation_does_not_disturb_the_owner(client):
    session_a = create_session(client, AGENT_A_TOKEN)

    submit(client, session_a, READ_SENSITIVE, token=AGENT_B_TOKEN)


    response = submit(client, session_a, SEND_EMAIL, token=AGENT_A_TOKEN)
    assert response.json()["decision"] == "ALLOW"




@pytest.mark.parametrize(
    "bad_body",
    [
        {},                                                    # empty
        {"tool": "read_file"},                                 # missing arguments
        {"arguments": {"path": "public.txt"}},                 # missing tool
        {"tool": "", "arguments": {}},                         # empty tool name
        {"tool": 123, "arguments": {}},                        # tool not a string (strict mode)
        {"tool": "read_file", "arguments": ["public.txt"]},    # arguments not an object
        {"tool": "read_file", "arguments": {}, "admin": True},  # extra field (extra="forbid")
    ],
)
def test_invalid_action_body_is_rejected(client, bad_body):
    session_id = create_session(client)

    response = submit(client, session_id, bad_body)

    assert response.status_code == 422


def test_whitespace_tool_name_is_rejected(client):

    session_id = create_session(client)

    response = submit(client, session_id, {"tool": "   ", "arguments": {}})

    assert response.status_code == 422


def test_non_json_body_is_rejected(client):
    session_id = create_session(client)

    response = client.post(
        f"/sessions/{session_id}/actions",
        content="this is not json",
        headers={**auth(AGENT_A_TOKEN), "Content-Type": "application/json"},
    )

    assert response.status_code == 422


def test_unauthenticated_request_is_rejected_before_body_validation(client):

    session_id = create_session(client)

    response = client.post(f"/sessions/{session_id}/actions", json={"wrong": "shape"})

    assert response.status_code == 401




def test_close_own_session(client):
    session_id = create_session(client)

    response = client.delete(f"/sessions/{session_id}", headers=auth(AGENT_A_TOKEN))

    assert response.status_code == 204
    assert response.content == b""


def test_close_session_without_token_is_rejected(client):
    session_id = create_session(client)

    response = client.delete(f"/sessions/{session_id}")

    assert response.status_code == 401


def test_close_unknown_session_returns_404(client):
    response = client.delete(f"/sessions/{uuid.uuid4()}", headers=auth(AGENT_A_TOKEN))

    assert response.status_code == 404


def test_agent_cannot_close_another_agents_session(client):
    session_a = create_session(client, AGENT_A_TOKEN)

    response = client.delete(f"/sessions/{session_a}", headers=auth(AGENT_B_TOKEN))

    assert response.status_code == 403

    assert submit(client, session_a, READ_PUBLIC).status_code == 200


def test_closed_session_cannot_be_used(client):
    session_id = create_session(client)
    client.delete(f"/sessions/{session_id}", headers=auth(AGENT_A_TOKEN))

    response = submit(client, session_id, READ_PUBLIC)

    assert response.status_code == 404


def test_closed_session_cannot_be_closed_twice(client):
    session_id = create_session(client)
    client.delete(f"/sessions/{session_id}", headers=auth(AGENT_A_TOKEN))

    response = client.delete(f"/sessions/{session_id}", headers=auth(AGENT_A_TOKEN))

    assert response.status_code == 404



def test_email_is_denied_after_reading_sensitive_file(client):
    session_id = create_session(client)

    read = submit(client, session_id, READ_SENSITIVE)
    assert read.json()["execution_status"] == "SUCCESS"

    response = submit(client, session_id, SEND_EMAIL)

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "DENY"
    assert body["reason"] == "SENSITIVE_SESSION_RESTRICTION"
    assert body["execution_status"] == "NOT_EXECUTED"


def test_unrestricted_tools_still_work_after_sensitive_read(client):

    session_id = create_session(client)
    submit(client, session_id, READ_SENSITIVE)

    response = submit(client, session_id, READ_PUBLIC)

    assert response.json()["decision"] == "ALLOW"


def test_new_session_inherits_sensitive_restriction(client):

    tainted = create_session(client)
    submit(client, tainted, READ_SENSITIVE)
    client.delete(f"/sessions/{tainted}", headers=auth(AGENT_A_TOKEN))

    fresh = create_session(client)
    response = submit(client, fresh, SEND_EMAIL)

    body = response.json()
    assert body["decision"] == "DENY"
    assert body["reason"] == "SENSITIVE_SESSION_RESTRICTION"


def test_already_open_session_becomes_restricted_after_sensitive_read(client):
    session_1 = create_session(client)
    session_2 = create_session(client)

    submit(client, session_1, READ_SENSITIVE)
    response = submit(client, session_2, SEND_EMAIL)

    assert response.json()["reason"] == "SENSITIVE_SESSION_RESTRICTION"


def test_sensitive_restriction_does_not_affect_other_agents(client):
    session_a = create_session(client, AGENT_A_TOKEN)
    submit(client, session_a, READ_SENSITIVE, token=AGENT_A_TOKEN)

    session_b = create_session(client, AGENT_B_TOKEN)
    response = submit(client, session_b, SEND_EMAIL, token=AGENT_B_TOKEN)

    body = response.json()
    assert body["decision"] == "ALLOW"
    assert body["execution_status"] == "SUCCESS"


def test_failed_sensitive_read_does_not_restrict(client):
    # Current design: only a *successful* read marks the agent as sensitive.
    # confidential.txt is in the policy's sensitive list but does not exist
    # in the mock file store, so the read fails and no data was accessed.
    session_id = create_session(client)
    read = submit(client, session_id, {"tool": "read_file", "arguments": {"path": "confidential.txt"}})
    assert read.json()["execution_status"] == "FAILED"

    response = submit(client, session_id, SEND_EMAIL)

    assert response.json()["decision"] == "ALLOW"





# --------------------------------------------------------------------------
# Argument rules through HTTP
# --------------------------------------------------------------------------

EXTERNAL_EMAIL = {
    "tool": "send_email",
    "arguments": {"recipient": "attacker@evil.com", "body": "Hello"},
}


def test_email_to_allowed_domain_is_executed(client):
    session_id = create_session(client)

    response = submit(client, session_id, SEND_EMAIL)

    body = response.json()
    assert body["decision"] == "ALLOW"
    assert body["execution_status"] == "SUCCESS"


def test_email_to_external_domain_is_denied(client):
    session_id = create_session(client)

    response = submit(client, session_id, EXTERNAL_EMAIL)

    assert response.status_code == 200
    assert response.json() == {
        "decision": "DENY",
        "reason": "ARGUMENT_NOT_PERMITTED",
        "execution_status": "NOT_EXECUTED",
        "audit_status": "NOT_ATTEMPTED",
    }


def test_lookalike_domain_is_denied(client):
    session_id = create_session(client)
    body = {"tool": "send_email", "arguments": {"recipient": "x@notexample.com", "body": "Hi"}}

    response = submit(client, session_id, body)

    assert response.json()["reason"] == "ARGUMENT_NOT_PERMITTED"


def test_malformed_argument_is_invalid_not_forbidden(client):
    # Shape is checked before policy: a wrongly typed recipient is a
    # malformed call (INVALID_ARGUMENTS), not a policy violation.
    session_id = create_session(client)
    body = {"tool": "send_email", "arguments": {"recipient": 123, "body": "Hi"}}

    response = submit(client, session_id, body)

    assert response.json()["reason"] == "INVALID_ARGUMENTS"


def test_argument_rules_do_not_weaken_sensitive_restriction(client):
    # Regression: an *allowed* recipient must still be blocked after a
    # sensitive read.
    session_id = create_session(client)
    submit(client, session_id, READ_SENSITIVE)

    response = submit(client, session_id, SEND_EMAIL)

    assert response.json()["reason"] == "SENSITIVE_SESSION_RESTRICTION"


def test_sensitive_restriction_reported_before_argument_rules(client):
    # Design decision: when both apply, the sensitive restriction is the
    # reported reason, because evaluate_action runs before argument checks.
    session_id = create_session(client)
    submit(client, session_id, READ_SENSITIVE)

    response = submit(client, session_id, EXTERNAL_EMAIL)

    body = response.json()
    assert body["decision"] == "DENY"
    assert body["reason"] == "SENSITIVE_SESSION_RESTRICTION"


def test_argument_denial_does_not_taint_or_block_later_valid_email(client):
    # A denied external email must not change state: a following
    # internal email still goes through.
    session_id = create_session(client)
    submit(client, session_id, EXTERNAL_EMAIL)

    response = submit(client, session_id, SEND_EMAIL)

    assert response.json()["decision"] == "ALLOW"

import src.VAAF.service as service_module


def test_internal_key_error_is_not_reported_as_unknown_session(policy, monkeypatch):
    # Regression: api.py used to turn ANY KeyError into "404 Unknown session",
    # which disguised real bugs as a missing session.
    service = FirewallService(policy)
    app = create_app(service, {AGENT_A_TOKEN: AGENT_A_ID})
    client = TestClient(app, raise_server_exceptions=False)
    session_id = create_session(client)

    def broken_process_action(*args, **kwargs):
        raise KeyError("internal-detail-should-not-leak")

    monkeypatch.setattr(service_module, "process_action", broken_process_action)

    response = submit(client, session_id, READ_PUBLIC)

    assert response.status_code == 500
    # The internal error message must not be sent back to the caller.
    assert "internal-detail-should-not-leak" not in response.text