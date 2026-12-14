"""
HTTP tests for the proxy endpoints.

  POST /fork                         {parent_id, n}                       -> 201 {branch_ids}
  POST /decide                       {target_id, method, host, path, body} -> 200 {decision, reason, decision_id}
  POST /decisions/{id}/outcome       {succeeded}                          -> 204
  POST /branches/{id}/commit                                              -> 200 {released: [{tool, arguments}]}
  POST /branches/{id}/discard                                             -> 204
  GET  /branches/{id}                                                     -> 200 {status, labels}

Errors: not found 404 · not yours 403 · wrong state 409 · malformed 422 · no/bad token 401.
"""

import uuid

import pytest
from fastapi.testclient import TestClient

from src.VAAF.api import create_app
from src.VAAF.service import FirewallService

A_TOKEN, A_ID = "test-token-agent-a", "agent_a"
B_TOKEN, B_ID = "test-token-agent-b", "agent_b"

HTTP_TOOLS = [f"http.{m}" for m in ("get", "head", "post", "put", "patch", "delete")]
WRITE_TOOLS = ["http.post", "http.put", "http.patch", "http.delete"]


@pytest.fixture
def client(policy):
    policy["allowed_tools"] += HTTP_TOOLS
    policy["effectful_tools"] = list(WRITE_TOOLS)
    policy["restricted_after_sensitive_access"] += WRITE_TOOLS
    policy["sensitive_arg"].append("/admin/secrets")
    policy["argument_rules"] = {
        tool: {"host": {"allowed_hosts": ["api.example.com"]}} for tool in HTTP_TOOLS
    }
    service = FirewallService(policy)
    return TestClient(create_app(service, {A_TOKEN: A_ID, B_TOKEN: B_ID}))


def auth(token=A_TOKEN):
    return {"Authorization": f"Bearer {token}"}


def new_session(client, token=A_TOKEN):
    r = client.post("/sessions", headers=auth(token))
    assert r.status_code == 201
    return r.json()["session_id"]


def fork(client, parent_id, n, token=A_TOKEN):
    return client.post("/fork", json={"parent_id": parent_id, "n": n}, headers=auth(token))


def branches(client, parent_id, n, token=A_TOKEN):
    r = fork(client, parent_id, n, token)
    assert r.status_code == 201, r.text
    return r.json()["branch_ids"]


def decide(client, target_id, method="get", host="api.example.com", path="/public", body="", token=A_TOKEN):
    return client.post(
        "/decide",
        json={"target_id": target_id, "method": method, "host": host, "path": path, "body": body},
        headers=auth(token),
    )


def outcome(client, decision_id, succeeded=True, token=A_TOKEN):
    return client.post(f"/decisions/{decision_id}/outcome", json={"succeeded": succeeded}, headers=auth(token))


def allow(client, target_id, **kw):
    r = decide(client, target_id, **kw)
    assert r.status_code == 200, r.text
    assert r.json()["decision"] == "ALLOW"
    return r.json()["decision_id"]


# --------------------------------------------------------------------------
# Authentication on every new endpoint
# --------------------------------------------------------------------------

@pytest.mark.parametrize("method, path, body", [
    ("post", "/fork", {"parent_id": "x", "n": 2}),
    ("post", "/decide", {"target_id": "x", "method": "get", "host": "api.example.com", "path": "/"}),
    ("post", f"/decisions/{uuid.uuid4()}/outcome", {"succeeded": True}),
    ("post", f"/branches/{uuid.uuid4()}/commit", None),
    ("post", f"/branches/{uuid.uuid4()}/discard", None),
    ("get", f"/branches/{uuid.uuid4()}", None),
])
@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong-token"}])
def test_new_endpoints_require_authentication(client, method, path, body, headers):
    kwargs = {"headers": headers}
    if body is not None:
        kwargs["json"] = body

    response = getattr(client, method)(path, **kwargs)

    assert response.status_code == 401


# --------------------------------------------------------------------------
# POST /fork
# --------------------------------------------------------------------------

def test_fork_session_returns_branch_ids(client):
    session = new_session(client)

    response = fork(client, session, 3)

    assert response.status_code == 201
    ids = response.json()["branch_ids"]
    assert len(ids) == 3 and len(set(ids)) == 3
    for b in ids:
        uuid.UUID(b)


def test_fork_a_branch(client):
    (b,) = branches(client, new_session(client), 1)

    assert len(branches(client, b, 2)) == 2


@pytest.mark.parametrize("body", [
    {"parent_id": "x", "n": 0},
    {"parent_id": "x", "n": 65},
    {"parent_id": "x", "n": "3"},
    {"parent_id": "x", "n": True},
    {"parent_id": "", "n": 2},
    {"n": 2},
    {"parent_id": "x", "n": 2, "extra": 1},
])
def test_fork_rejects_malformed_body(client, body):
    response = client.post("/fork", json=body, headers=auth())

    assert response.status_code == 422


def test_fork_unknown_parent_is_404(client):
    assert fork(client, str(uuid.uuid4()), 2).status_code == 404


def test_fork_other_agents_session_is_403(client):
    session = new_session(client, A_TOKEN)

    assert fork(client, session, 2, token=B_TOKEN).status_code == 403


def test_fork_already_forked_session_is_409(client):
    session = new_session(client)
    branches(client, session, 2)

    assert fork(client, session, 2).status_code == 409


# --------------------------------------------------------------------------
# POST /decide
# --------------------------------------------------------------------------

def test_decide_allowed_request(client):
    session = new_session(client)

    response = decide(client, session)

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "ALLOW"
    assert body["reason"] == "ALLOWED_TOOL"
    uuid.UUID(body["decision_id"])


def test_decide_disallowed_host(client):
    response = decide(client, new_session(client), host="evil.com")

    assert response.status_code == 200
    assert response.json() == {
        "decision": "DENY",
        "reason": "ARGUMENT_NOT_PERMITTED",
        "decision_id": None,
    }


def test_decide_write_in_branch_is_held(client):
    (b,) = branches(client, new_session(client), 1)

    response = decide(client, b, method="post", path="/issues", body='{"t": 1}')

    assert response.json() == {"decision": "HOLD", "reason": "HELD_FOR_COMMIT", "decision_id": None}


def test_decide_write_in_session_is_allowed(client):
    response = decide(client, new_session(client), method="post", path="/issues")

    assert response.json()["decision"] == "ALLOW"


@pytest.mark.parametrize("override", [
    {"method": "TRACE"},
    {"host": "api.example.com:443"},
    {"host": "https://api.example.com"},
    {"host": "*.example.com"},
    {"path": "no-leading-slash"},
])
def test_decide_malformed_http_is_422(client, override):
    payload = {"target_id": new_session(client), "method": "get", "host": "api.example.com", "path": "/"}
    payload.update(override)

    response = client.post("/decide", json=payload, headers=auth())

    assert response.status_code == 422


@pytest.mark.parametrize("extra", [{"headers": {"Authorization": "x"}}, {"cookies": "x"}])
def test_decide_rejects_headers_and_extra_fields(client, extra):
    payload = {"target_id": new_session(client), "method": "get", "host": "api.example.com", "path": "/"}
    payload.update(extra)

    assert client.post("/decide", json=payload, headers=auth()).status_code == 422


def test_decide_unknown_target_is_404(client):
    assert decide(client, str(uuid.uuid4())).status_code == 404


def test_decide_other_agents_session_is_403(client):
    session = new_session(client, A_TOKEN)

    assert decide(client, session, token=B_TOKEN).status_code == 403


def test_decide_other_agents_branch_is_403(client):
    (b,) = branches(client, new_session(client, A_TOKEN), 1)

    assert decide(client, b, token=B_TOKEN).status_code == 403


def test_decide_on_forked_session_is_409(client):
    session = new_session(client)
    branches(client, session, 2)

    assert decide(client, session).status_code == 409


# --------------------------------------------------------------------------
# POST /decisions/{id}/outcome
# --------------------------------------------------------------------------

def test_report_outcome_is_204(client):
    decision_id = allow(client, new_session(client))

    response = outcome(client, decision_id)

    assert response.status_code == 204
    assert response.content == b""


def test_outcome_twice_is_404(client):
    decision_id = allow(client, new_session(client))
    outcome(client, decision_id)

    assert outcome(client, decision_id).status_code == 404


def test_unknown_outcome_is_404(client):
    assert outcome(client, str(uuid.uuid4())).status_code == 404


def test_other_agent_cannot_report_outcome(client):
    decision_id = allow(client, new_session(client, A_TOKEN))

    assert outcome(client, decision_id, token=B_TOKEN).status_code == 403
    assert outcome(client, decision_id, token=A_TOKEN).status_code == 204


@pytest.mark.parametrize("body", [{"succeeded": "true"}, {"succeeded": 1}, {}, {"succeeded": True, "x": 1}])
def test_outcome_rejects_malformed_body(client, body):
    decision_id = allow(client, new_session(client))

    response = client.post(f"/decisions/{decision_id}/outcome", json=body, headers=auth())

    assert response.status_code == 422


def test_reported_sensitive_read_restricts_writes(client):
    session = new_session(client)
    outcome(client, allow(client, session, path="/admin/secrets"), succeeded=True)

    response = decide(client, session, method="post", path="/issues")

    assert response.json()["reason"] == "SENSITIVE_SESSION_RESTRICTION"


def test_failed_sensitive_read_does_not_restrict(client):
    session = new_session(client)
    outcome(client, allow(client, session, path="/admin/secrets"), succeeded=False)

    assert decide(client, session, method="post", path="/issues").json()["decision"] == "ALLOW"


# --------------------------------------------------------------------------
# Commit, discard, branch info
# --------------------------------------------------------------------------

def test_commit_releases_held_requests(client):
    session = new_session(client)
    b1, b2 = branches(client, session, 2)
    decide(client, b1, method="post", path="/issues", body='{"n": 1}')
    decide(client, b2, method="post", path="/issues", body='{"n": 2}')

    response = client.post(f"/branches/{b2}/commit", headers=auth())

    assert response.status_code == 200
    assert response.json() == {
        "released": [
            {"tool": "http.post", "arguments": {"host": "api.example.com", "path": "/issues", "body": '{"n": 2}'}}
        ]
    }


def test_commit_with_pending_outcome_is_409(client):
    (b,) = branches(client, new_session(client), 1)
    decision_id = allow(client, b, path="/admin/secrets")

    assert client.post(f"/branches/{b}/commit", headers=auth()).status_code == 409

    outcome(client, decision_id)
    assert client.post(f"/branches/{b}/commit", headers=auth()).status_code == 200


def test_commit_twice_is_409(client):
    (b,) = branches(client, new_session(client), 1)
    client.post(f"/branches/{b}/commit", headers=auth())

    assert client.post(f"/branches/{b}/commit", headers=auth()).status_code == 409


def test_commit_other_agents_branch_is_403(client):
    (b,) = branches(client, new_session(client, A_TOKEN), 1)

    assert client.post(f"/branches/{b}/commit", headers=auth(B_TOKEN)).status_code == 403


def test_commit_unknown_branch_is_404(client):
    assert client.post(f"/branches/{uuid.uuid4()}/commit", headers=auth()).status_code == 404


def test_discard_is_204_and_branch_becomes_unusable(client):
    b1, _ = branches(client, new_session(client), 2)

    response = client.post(f"/branches/{b1}/discard", headers=auth())

    assert response.status_code == 204
    assert decide(client, b1).status_code == 409


def test_discard_other_agents_branch_is_403(client):
    (b,) = branches(client, new_session(client, A_TOKEN), 1)

    assert client.post(f"/branches/{b}/discard", headers=auth(B_TOKEN)).status_code == 403


def test_branch_info(client):
    (b,) = branches(client, new_session(client), 1)
    outcome(client, allow(client, b, path="/admin/secrets"), succeeded=True)

    response = client.get(f"/branches/{b}", headers=auth())

    assert response.status_code == 200
    assert response.json() == {"status": "OPEN", "labels": ["sensitive"]}


def test_branch_info_other_agent_is_403(client):
    (b,) = branches(client, new_session(client, A_TOKEN), 1)

    assert client.get(f"/branches/{b}", headers=auth(B_TOKEN)).status_code == 403


def test_not_found_errors_do_not_echo_ids(client):
    missing = str(uuid.uuid4())

    response = client.get(f"/branches/{missing}", headers=auth())

    assert response.status_code == 404
    assert missing not in response.text


# --------------------------------------------------------------------------
# The MVP demo, over HTTP
# --------------------------------------------------------------------------

def test_five_branches_open_an_issue_exactly_one_is_released(client):
    session = new_session(client)
    ids = branches(client, session, 5)

    for n, b in enumerate(ids):
        outcome(client, allow(client, b, path="/repos/o/r"), succeeded=True)
        r = decide(client, b, method="post", path="/repos/o/r/issues", body=f'{{"title": "try {n}"}}')
        assert r.json()["decision"] == "HOLD"

    released = client.post(f"/branches/{ids[2]}/commit", headers=auth()).json()["released"]

    assert released == [{
        "tool": "http.post",
        "arguments": {"host": "api.example.com", "path": "/repos/o/r/issues", "body": '{"title": "try 2"}'},
    }]
    for loser in ids[:2] + ids[3:]:
        assert client.get(f"/branches/{loser}", headers=auth()).json()["status"] == "DISCARDED"

def test_tool_action_on_forked_session_is_409_not_500(client):
    session = new_session(client)
    branches(client, session, 2)

    response = client.post(
        f"/sessions/{session}/actions",
        json={"tool": "read_file", "arguments": {"path": "public.txt"}},
        headers=auth(),
    )

    assert response.status_code == 409