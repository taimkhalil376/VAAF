import json
from pathlib import Path
from models import *


def decide(action: Action, policy: dict) -> Decision:
    if action.tool in policy["blocked_tools"]:
        decision = Decision.DENY

    elif action.tool in policy["approval_required"]:
        decision = Decision.REQUIRE_APPROVAL

    elif action.tool in policy["allowed_tools"]:
        decision = Decision.ALLOW

    else:
        decision = Decision.DENY

    return decision



def evaluate_action(action: Action, agentstate: AgentState, policy: dict) -> Decision:
    if not agentstate.history :
        decision = decide(action, policy)
        agentstate.recordHistory(action, decision)


    else:
        decision = decide(action, policy)
        for act in agentstate.history:
            if act.arguments["data_sensitivity"] == DataSensitivity.HIGH.value:
                sens_index = agentstate.history.index(act)
                if agentstate.decision_history[sens_index] == Decision.ALLOW:
                    decision = Decision.DENY

        agentstate.recordHistory(action, decision)

    return decision



















if __name__ == '__main__':
    example_output = Action("write_file", {"file" : "sensitive_data"})
    example_agent = AgentState("agent_001", "s_001")


    json_path = Path(__file__).resolve().parent.parent.parent  / "policies" / "default.json"
    with open(json_path, "r") as file:
        data = json.load(file)






