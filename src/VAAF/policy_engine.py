import json
from pathlib import Path



from .models import *
from .hosts import is_plain_host


#hard limiter for actions the agent is not supposed to do or is freely allowed to do.
def decide(action: Action, policy: dict) -> PolicyDecision:
    if action.tool in policy["blocked_tools"]:
        decision = Decision.DENY
        reason = Decision_Reason.BLOCKED_TOOL

    elif action.tool in policy["approval_required"]:
        decision = Decision.REQUIRE_APPROVAL
        reason = Decision_Reason.APPROVAL_REQUIRED


    elif action.tool in policy["allowed_tools"]:
        decision = Decision.ALLOW
        reason = Decision_Reason.ALLOWED_TOOL

    else:
        decision = Decision.DENY
        reason = Decision_Reason.DEFAULT_DENY

    policy_decision = PolicyDecision(decision, reason)

    return policy_decision

#determines whether the argument for an action is sensitive.
def is_sensitive(action: Action, policy: dict) -> bool:
    return any(
        value in policy["sensitive_arg"] for value in action.arguments.values()
    )


#evaluates whether action is allowed or not
def evaluate_action(action: Action, agentstate: AgentState, policy: dict) -> PolicyDecision:

    policy_decision = decide(action, policy)


    if policy_decision.decision == Decision.DENY:
        return policy_decision


    if agentstate.has_accessed_sens_info:
        if action.tool in policy["restricted_after_sensitive_access"]:
            return PolicyDecision(Decision.DENY, Decision_Reason.SENSITIVE_SESSION_RESTRICTION)




    return policy_decision

def is_allowed_recipient(recipient: str, allowed_domains: list[str]) -> bool:

    allowed_domains_lower = [domain.lower() for domain in allowed_domains]
    if recipient.count("@") != 1:
        return False
    recipient = recipient.lower()
    local, domain = recipient.split("@")
    punct = [","]
    if any(
        x in local for x in punct
    ):

        return False
    if any(
            ch.isspace() for ch in recipient
    ):
        return False
    if not local:
        return False
    return domain in allowed_domains_lower

def is_allowed_host(host: str, allowed_hosts: list[str]) -> bool:
    if not is_plain_host(host):
        return False
    return host.lower() in [h.lower() for h in allowed_hosts]

def check_argument_rules(action: Action, policy: dict) -> bool:
    tool_rules = policy["argument_rules"].get(action.tool)
    if tool_rules is None:
        return True
    for arg_name, rule in tool_rules.items():
        value = action.arguments.get(arg_name)
        if not isinstance(value, str):
            return False
        if "allowed_domains" in rule:
            if not is_allowed_recipient(value, rule["allowed_domains"]):
                return False
        elif "allowed_hosts" in rule:
            if not is_allowed_host(value, rule["allowed_hosts"]):
                return False
        else:
            return False
    return True























if __name__ == '__main__':
    example_output = Action("write_file", {"file" : "sensitive_data"})
    example_agent = AgentState("agent_001", "s_001")


    json_path = Path(__file__).resolve().parent.parent.parent  / "policies" / "default.json"
    with open(json_path, "r") as file:
        data = json.load(file)






