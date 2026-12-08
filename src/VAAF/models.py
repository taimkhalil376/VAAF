from dataclasses import dataclass, field
from enum import Enum


class Decision(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"

class DataSensitivity(Enum):
    LOW = "LOW"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"


@dataclass
class Action:
    tool: str
    arguments: dict


@dataclass
class AgentState:
    agent_id : str
    session_id: str
    history : list[Action] = field(default_factory=list)
    decision_history : list[Decision] = field(default_factory=list)

    def recordHistory(self, action: Action, decision: Decision):
        self.history.append(action)
        self.decision_history.append(decision)






if __name__ == '__main__':
    print(Decision.DENY.value)