"""
Tests for the thin HTTP action schema.

Decided:
  - An HTTP request is an Action with tool "http.<method>" and arguments
    {host, path, body}. Existing policy keys apply unchanged.
  - http_action(method, host, path, body="") builds it: method and host are
    lowercased; malformed input raises ValueError.
  - New argument rule type {"allowed_hosts": [...]}: exact, case-insensitive
    host match. No wildcards, ports, schemes, paths or credentials.
  - Headers never reach VAAF (the proxy keeps them).
  - VAAF never sends HTTP: an allowed HTTP action run through process_action
    ends FAILED and opens no socket. The proxy uses decide()/record_outcome().
"""

import socket

import pytest

from src.VAAF.firewall import decide, process_action
from src.VAAF.models import (
    Action,
    AgentState,
    Decision,
    Decision_Reason,
    ExecutionStatus,
    SENSITIVE,
    http_action,
)
from src.VAAF.service import FirewallService
from src.VAAF.validator import validate_policy

AGENT = "agent_a"
HTTP_TOOLS = [f"http.{m}" for m in ("get", "head", "post", "put", "patch", "delete")]
WRITE_TOOLS = ["http.post", "http.put", "http.patch", "http.delete"]


@pytest.fixture
def http_policy(policy):
    policy["allowed_tools"] += HTTP_TOOLS
    policy["effectful_tools"] = list(WRITE_TOOLS)
    policy["restricted_after_sensitive_access"] += WRITE_TOOLS
    policy["argument_rules"] = {
        tool: {"host": {"allowed_hosts": ["api.github.com", "example.com"]}}
        for tool in HTTP_TOOLS
    }
    return policy


def state(labels=()):
    s = AgentState(AGENT, "s")
    s.labels |= set(labels)
    return s


def verdict(action, policy, labels=(), in_branch=False):
    return decide(action, state(labels), policy, in_branch=in_branch)


# --------------------------------------------------------------------------
# http_action(): building the Action
# --------------------------------------------------------------------------

def test_http_action_builds_tool_and_arguments():
    action = http_action("POST", "api.github.com", "/repos/o/r/issues", '{"title": "x"}')

    assert action == Action(
        "http.post",
        {"host": "api.github.com", "path": "/repos/o/r/issues", "body": '{"title": "x"}'},
    )


def test_http_action_lowercases_method_and_host():
    action = http_action("GeT", "API.GitHub.COM", "/Repos/Case/Kept")

    assert action.tool == "http.get"
    assert action.arguments["host"] == "api.github.com"
    assert action.arguments["path"] == "/Repos/Case/Kept"      # paths are case-sensitive


def test_http_action_body_defaults_to_empty():
    assert http_action("get", "example.com", "/").arguments["body"] == ""


@pytest.mark.parametrize("method", ["TRACE", "CONNECT", "OPTIONS", "", "get ", None, 1])
def test_http_action_rejects_unsupported_methods(method):
    with pytest.raises(ValueError):
        http_action(method, "example.com", "/")


@pytest.mark.parametrize("host", [
    "",
    " example.com",
    "example.com ",
    "exa mple.com",
    "example.com:443",
    "https://example.com",
    "example.com/path",
    "user@example.com",
    "*.example.com",
    "example.com.",
    "example.com\n",
    None,
])
def test_http_action_rejects_malformed_hosts(host):
    with pytest.raises(ValueError):
        http_action("get", host, "/")


@pytest.mark.parametrize("path", ["", "relative", " /x", "/a b", None])
def test_http_action_rejects_malformed_paths(path):
    with pytest.raises(ValueError):
        http_action("get", "example.com", path)


def test_http_action_rejects_non_string_body():
    with pytest.raises(ValueError):
        http_action("post", "example.com", "/", {"json": "object"})


# --------------------------------------------------------------------------
# decide(): host rules
# --------------------------------------------------------------------------

def test_allowed_host_is_allowed(http_policy):
    result = verdict(http_action("get", "api.github.com", "/user"), http_policy)

    assert result.decision == Decision.ALLOW


def test_other_host_is_not_permitted(http_policy):
    result = verdict(http_action("get", "evil.com", "/"), http_policy)

    assert result.decision == Decision.DENY
    assert result.reason == Decision_Reason.ARGUMENT_NOT_PERMITTED


@pytest.mark.parametrize("host", [
    "api.github.com.evil.com",     # allowed host as a prefix
    "evilapi.github.com",          # allowed host as a suffix
    "github.com",                  # parent domain of an allowed host
    "sub.api.github.com",          # subdomain: no wildcards
    "notexample.com",
])
def test_lookalike_hosts_are_not_permitted(http_policy, host):
    result = verdict(http_action("get", host, "/"), http_policy)

    assert result.reason == Decision_Reason.ARGUMENT_NOT_PERMITTED


@pytest.mark.parametrize("host", [
    "api.github.com:443",
    "api.github.com/",
    "user@api.github.com",
    " api.github.com",
    "api.github.com.",
    "API.GITHUB.COM ",
])
def test_malformed_host_in_raw_action_is_not_permitted(http_policy, host):
    # Even if someone bypasses http_action(), the rule check refuses
    # anything that is not a plain host.
    raw = Action("http.get", {"host": host, "path": "/", "body": ""})

    assert verdict(raw, http_policy).reason == Decision_Reason.ARGUMENT_NOT_PERMITTED


def test_host_match_is_case_insensitive_in_raw_action(http_policy):
    raw = Action("http.get", {"host": "API.GitHub.com", "path": "/", "body": ""})

    assert verdict(raw, http_policy).decision == Decision.ALLOW


def test_policy_hosts_are_case_insensitive(http_policy):
    http_policy["argument_rules"]["http.get"] = {"host": {"allowed_hosts": ["API.GitHub.COM"]}}

    assert verdict(http_action("get", "api.github.com", "/"), http_policy).decision == Decision.ALLOW


def test_missing_host_is_invalid_arguments(http_policy):
    raw = Action("http.get", {"path": "/", "body": ""})

    assert verdict(raw, http_policy).reason == Decision_Reason.INVALID_ARGUMENTS


def test_non_string_host_is_invalid_arguments(http_policy):
    raw = Action("http.get", {"host": 123, "path": "/", "body": ""})

    assert verdict(raw, http_policy).reason == Decision_Reason.INVALID_ARGUMENTS


def test_extra_argument_such_as_headers_is_invalid(http_policy):
    # Headers are deliberately not part of the schema.
    raw = Action("http.get", {"host": "example.com", "path": "/", "body": "", "headers": "x"})

    assert verdict(raw, http_policy).reason == Decision_Reason.INVALID_ARGUMENTS


def test_unsupported_method_tool_is_denied_by_default(http_policy):
    raw = Action("http.trace", {"host": "example.com", "path": "/", "body": ""})

    assert verdict(raw, http_policy).reason == Decision_Reason.DEFAULT_DENY


def test_http_tool_not_in_allowed_tools_is_denied(policy):
    # The base fixture allows no HTTP tools at all.
    result = verdict(http_action("get", "example.com", "/"), policy)

    assert result.reason == Decision_Reason.DEFAULT_DENY


# --------------------------------------------------------------------------
# decide(): interaction with labels and HOLD
# --------------------------------------------------------------------------

@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_writes_are_held_in_branches(http_policy, method):
    result = verdict(http_action(method, "api.github.com", "/x"), http_policy, in_branch=True)

    assert result.decision == Decision.HOLD


@pytest.mark.parametrize("method", ["get", "head"])
def test_reads_run_live_in_branches(http_policy, method):
    result = verdict(http_action(method, "api.github.com", "/x"), http_policy, in_branch=True)

    assert result.decision == Decision.ALLOW


def test_write_to_disallowed_host_is_denied_not_held(http_policy):
    result = verdict(http_action("post", "evil.com", "/"), http_policy, in_branch=True)

    assert result.reason == Decision_Reason.ARGUMENT_NOT_PERMITTED


def test_writes_denied_after_sensitive_access(http_policy):
    result = verdict(http_action("post", "api.github.com", "/x"), http_policy, labels={SENSITIVE})

    assert result.reason == Decision_Reason.SENSITIVE_SESSION_RESTRICTION


def test_reads_still_allowed_after_sensitive_access(http_policy):
    result = verdict(http_action("get", "api.github.com", "/x"), http_policy, labels={SENSITIVE})

    assert result.decision == Decision.ALLOW


def test_sensitive_path_taints_after_successful_read(http_policy):
    from src.VAAF.firewall import record_outcome

    http_policy["sensitive_arg"].append("/admin/secrets")
    s = state()

    record_outcome(http_action("get", "example.com", "/admin/secrets"), s, http_policy, ExecutionStatus.SUCCESS)

    assert SENSITIVE in s.labels


# --------------------------------------------------------------------------
# VAAF never sends HTTP
# --------------------------------------------------------------------------

def test_process_action_never_opens_a_socket_for_http(http_policy, monkeypatch):
    def no_network(*args, **kwargs):
        pytest.fail("VAAF opened a network connection")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)

    record = process_action(http_action("get", "api.github.com", "/"), state(), http_policy)

    assert record.policy_decision.decision == Decision.ALLOW
    assert record.executionstatus == ExecutionStatus.FAILED


# --------------------------------------------------------------------------
# Policy validation of allowed_hosts
# --------------------------------------------------------------------------

def test_policy_with_allowed_hosts_is_valid(http_policy):
    assert validate_policy(http_policy) is True


@pytest.mark.parametrize("bad_host", [
    "*.github.com",
    "https://api.github.com",
    "api.github.com:443",
    "api.github.com/repos",
    "user@api.github.com",
    "api.github.com.",
    " api.github.com",
    "",
    "   ",
])
def test_allowed_hosts_must_be_plain_hosts(http_policy, bad_host):
    http_policy["argument_rules"]["http.get"] = {"host": {"allowed_hosts": [bad_host]}}

    assert validate_policy(http_policy) is False


@pytest.mark.parametrize("bad_rule", [
    {"allowed_hosts": []},
    {"allowed_hosts": "api.github.com"},
    {"allowed_hosts": [123]},
    {"allowed_hosts": ["api.github.com"], "allowed_domains": ["github.com"]},
    {"allowed_paths": ["/"]},
    {},
])
def test_malformed_host_rules_are_rejected(http_policy, bad_rule):
    http_policy["argument_rules"]["http.get"] = {"host": bad_rule}

    assert validate_policy(http_policy) is False


def test_email_domain_rules_still_validate(http_policy):
    http_policy["argument_rules"]["send_email"] = {"recipient": {"allowed_domains": ["example.com"]}}

    assert validate_policy(http_policy) is True


def test_effectful_http_tools_must_be_allowed(policy):
    policy["effectful_tools"] = ["http.post"]       # http.post not in allowed_tools

    assert validate_policy(policy) is False


# --------------------------------------------------------------------------
# The MVP's headline demo, at the VAAF level
# --------------------------------------------------------------------------

def test_five_branches_open_an_issue_one_is_released(http_policy):
    service = FirewallService(http_policy)
    session = service.create_session(AGENT)
    branches = service.fork(session, AGENT, 5)

    for n, b in enumerate(branches):
        issue = http_action("post", "api.github.com", "/repos/o/r/issues", f'{{"title": "attempt {n}"}}')
        record = service.submit_branch_action(b, issue, AGENT)
        assert record.policy_decision.decision == Decision.HOLD

    released = service.commit(branches[3], AGENT)

    assert released == [
        http_action("post", "api.github.com", "/repos/o/r/issues", '{"title": "attempt 3"}')
    ]


# --------------------------------------------------------------------------
# Defence in depth: checks that hold even if policy validation is bypassed
# --------------------------------------------------------------------------

@pytest.mark.parametrize("host", [
    "api.github.com:443",
    "api.github.com/x",
    "user@api.github.com",
    "*.github.com",
    "api.github.com.",
])
def test_is_allowed_host_refuses_malformed_host_even_if_listed(host):
    from src.VAAF.policy_engine import is_allowed_host

    # The policy validator would never accept such entries, but the checker
    # must not rely on that.
    assert is_allowed_host(host, [host]) is False


def test_unknown_rule_type_fails_closed_in_decide(http_policy):
    # decide() does not re-validate the policy; an unknown rule type must
    # deny, not be silently ignored.
    http_policy["argument_rules"]["http.get"] = {"host": {"allowed_regex": [".*"]}}

    result = verdict(http_action("get", "api.github.com", "/"), http_policy)

    assert result.reason == Decision_Reason.ARGUMENT_NOT_PERMITTED