from dataclasses import dataclass, field
from enum import Enum


class Decision(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"



@dataclass
class Action:
    tool: str
    arguments: dict

class ExecutionStatus(Enum):
    NOT_EXECUTED = "NOT_EXECUTED"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"

@dataclass
class ActionRecord:
    action: Action
    decision: Decision
    executionstatus: ExecutionStatus


@dataclass
class AgentState:
    agent_id : str
    session_id: str
    history: list[ActionRecord] = field(default_factory=list)
    has_accessed_sens_info: bool = False

    def recordHistory(self, actionrecord: ActionRecord):
        self.history.append(actionrecord)






if __name__ == '__main__':
    print(Decision.DENY.value)