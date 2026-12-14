import pytest

from src.VAAF.policy_engine import is_allowed_recipient

ALLOWED = ["ourcompany.com"]

@pytest.mark.parametrize("recipient", [
    "alice@ourcompany.com",
    "a-dei@ourcompany.com",
    "AlicE@OuRcOmpAny.com",

])
def test_allowed_recipients(recipient):
    assert is_allowed_recipient(recipient, ALLOWED)

@pytest.mark.parametrize("recipient", [
    "alice@evil.com",
    "a,bli@ourcompany.com",
    "@ourcompany.com",
    "al ide@ourcompany.com",
    "alice@notourcompany.com",
    "attacker@evil.com@ourcompany.com",
    "attacker@evil.com,bob@ourcompany.com",
    "",
    "alice@ourcompany.com " ,
    "x\nbcc@ourcompany.com",
    "alice@"

])
def test_rejected_recipients(recipient):
    assert not is_allowed_recipient(recipient, ALLOWED)