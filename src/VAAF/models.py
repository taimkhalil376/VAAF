from dataclasses import dataclass, field
from enum import Enum

from .hosts import is_plain_host


class Decision(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    HOLD = "HOLD"

class AuditStatus(Enum):
    NOT_ATTEMPTED = "NOT_ATTEMPTED"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"


@dataclass
class Action:
    tool: str
    arguments: dict

class ExecutionStatus(Enum):
    NOT_EXECUTED = "NOT_EXECUTED"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    HELD = "HELD"
class Decision_Reason(Enum):
    BLOCKED_TOOL = "BLOCKED_TOOL"
    DEFAULT_DENY = "DEFAULT_DENY"
    SENSITIVE_SESSION_RESTRICTION = "SENSITIVE_SESSION_RESTRICTION"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    ALLOWED_TOOL = "ALLOWED_TOOL"
    INVALID_ACTION_STRUCTURE = "INVALID_ACTION_STRUCTURE"
    ARGUMENT_NOT_PERMITTED = "ARGUMENT_NOT_PERMITTED"
    HELD_FOR_COMMIT = "HELD_FOR_COMMIT"


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    reason: Decision_Reason

@dataclass
class ActionRecord:
    action: Action
    policy_decision: PolicyDecision
    executionstatus: ExecutionStatus
    audit_status: AuditStatus = AuditStatus.NOT_ATTEMPTED


SENSITIVE = "sensitive"
UNTRUSTED = "untrusted"


@dataclass
class AgentState:
    agent_id: str
    session_id: str
    history: list[ActionRecord] = field(default_factory=list)
    labels: set[str] = field(default_factory=set)

    @property
    def has_accessed_sens_info(self) -> bool:
        return SENSITIVE in self.labels

    @has_accessed_sens_info.setter
    def has_accessed_sens_info(self, value: bool) -> None:
        if value is not True:
            raise ValueError("Labels can only be added, never removed")
        self.labels.add(SENSITIVE)

    def recordHistory(self, actionrecord: ActionRecord):
        self.history.append(actionrecord)


@dataclass(frozen=True)
class AuditEvent:
    action_id: str
    timestamp: str
    agent_id: str
    session_id: str
    tool: str
    decision: str
    reason: str
    execution_status: str
    sensitive_state_before: bool
    sensitive_state_after: bool

class BranchStatus(Enum):
    OPEN = "OPEN"
    FORKED = "FORKED"
    COMMITTED = "COMMITTED"
    DISCARDED = "DISCARDED"


@dataclass
class Branch:
    branch_id: str
    agent_id: str
    session_id: str
    parent_branch_id: str | None   # None = forked straight from the session
    state: AgentState              # its own labels + history
    status: BranchStatus = BranchStatus.OPEN
    children: list[str] = field(default_factory=list)
    held: list[Action] = field(default_factory=list)

HTTP_METHODS = ("get", "head", "post", "put", "patch", "delete")

def http_action(method: str, host: str, path: str, body: str = "") -> Action:
    if not isinstance(method, str) or method.lower() not in HTTP_METHODS:
        raise ValueError("Unsupported HTTP method")
    if not is_plain_host(host):
        raise ValueError("Invalid host")
    if not isinstance(path, str) or not path.startswith("/") or any(ch.isspace() for ch in path):
        raise ValueError("Invalid path")
    if not isinstance(body, str):
        raise ValueError("Bodu must be a string")
    return Action(f"http.{method.lower()}", {"host": host.lower(), "path": path, "body": body})


if __name__ == '__main__':
    print(Decision.DENY.value)