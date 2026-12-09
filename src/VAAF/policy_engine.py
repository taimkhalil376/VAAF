import json
from pathlib import Path
from .models import *

#hard limiter for actions the agent is not supposed to do or is freely allowed to do.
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

#determines whether the argument for an action is sensitive.
def is_sensitive(action: Action, policy: dict) -> bool:
    return any(
        value in policy["sensitive_arg"] for value in action.arguments.values()
    )


#evaluates whether action is allowed or not
def evaluate_action(action: Action, agentstate: AgentState, policy: dict) -> Decision:

    decision = decide(action, policy)
    print(f"initial decision: {decision}")

    if agentstate.has_accessed_sens_info:
        if action.tool in policy["restricted_after_sensitive_access"]:
            decision = Decision.DENY

    if decision == decision.ALLOW and is_sensitive(action, policy):
            agentstate.has_accessed_sens_info = True

    agentstate.recordHistory(action, decision)
    print(decision)


    return decision



















if __name__ == '__main__':
    example_output = Action("write_file", {"file" : "sensitive_data"})
    example_agent = AgentState("agent_001", "s_001")


    json_path = Path(__file__).resolve().parent.parent.parent  / "policies" / "default.json"
    with open(json_path, "r") as file:
        data = json.load(file)






