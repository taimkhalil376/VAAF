import pytest

from src.VAAF.models import Action
from src.VAAF.validator import (
    validate_action,
    validate_argument_rules,
    validate_policy,
    validate_tool_argument,
)


@pytest.mark.parametrize("action, expected", [
    (Action("read_file", {"path": "public.txt"}), True),
    (Action("", {}), False),
    (Action("   ", {}), False),
    (Action(123, {}), False),
    (Action("read_file", None), False),
    (Action("read_file", []), False),
    (Action("read_file", {123: "public.txt"}), False),
    (Action("read_file", {}), True),
    (None, False),
])
def test_action_validation(action, expected):
    assert validate_action(action) == expected

@pytest.mark.parametrize("action, expected", [
    (Action("read_file", {"path": "public.txt"}), True),
    (Action("read_file", {"path": 123}), False),
    (Action("read_file", {"path": None}), False),
    (Action("read_file", {}), False),
    (Action("read_file", {"filename": "public.txt"}), False),
    (Action("read_file", {"path": "public.txt", "extra": True}), False),
    (Action("unknown_tool", {}), False),
])
def test_tool_argument_validation(action, expected):
    assert validate_tool_argument(action) == expected


def test_unexpected_key(policy):
    policy["unknown_key"] = []
    assert validate_policy(policy) is False


def test_invalid_default_decision(policy):
    policy["default_decision"] = "ALLOW"
    assert validate_policy(policy) is False

def test_valid_policy(policy):
    assert validate_policy(policy) is True


@pytest.mark.parametrize("first, second", [
    ("allowed_tools", "blocked_tools"),
    ("allowed_tools", "approval_required"),
    ("blocked_tools", "approval_required"),
])
def test_contradictory_policy(policy, first, second):
    policy[first].append("example_tool")
    policy[second].append("example_tool")

    assert validate_policy(policy) is False
@pytest.mark.parametrize("bad_rules", [
    [],
    {"send_emil": {"recipient": {"allowed_domains": ["ourcompany.com"]}}},
    {"send_email": {"recipient": {"": ["ourcompany.com"]}}}, #no allowed_domain
    {"send_email": {"recipient": {"allowed_domains": "ourcompany.com"}}} #not a list

] )
def test_bad_argument_rules(bad_rules, policy):
    validation = validate_argument_rules(bad_rules, policy)

    assert validation is False

def test_validate_policy_rejects_bad_argument_rules(policy):
    policy["argument_rules"] = []          # anything invalid
    assert validate_policy(policy) is False