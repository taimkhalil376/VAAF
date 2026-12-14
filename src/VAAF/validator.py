import inspect



from .models import Action
from .executor import TOOLS


def validate_action(action: Action) -> bool:
    if not isinstance(action, Action):
        return False

    if not isinstance(action.tool, str) or not action.tool.strip():
        return False

    if not isinstance(action.arguments, dict):
        return False

    if not all(isinstance(key, str) for key in action.arguments):
        return False

    return True

def validate_tool_argument(action: Action) -> bool:
    if not validate_action(action):
        return False

    if action.tool not in TOOLS:
        return False


    func = TOOLS[action.tool]
    signature = inspect.signature(func)

    try:
        bound = signature.bind(**action.arguments)
    except TypeError:
        return False

    for name, value in bound.arguments.items():
        expected_type = signature.parameters[name].annotation

        if expected_type not in (int, str, float, bool):
            return False

        if expected_type != type(value):
            return False

    return True


def has_no_contradiction(policy: dict) -> bool:
    allowed_tools = set(policy["allowed_tools"])
    blocked_tools = set(policy["blocked_tools"])
    approval_tools = set(policy["approval_required"])

    return (allowed_tools.isdisjoint(blocked_tools) and
            allowed_tools.isdisjoint(approval_tools) and
            blocked_tools.isdisjoint(approval_tools))


def validate_policy(policy: dict) -> bool:
    if not isinstance(policy, dict):
        return False

    list_keys = {
        "allowed_tools",
        "blocked_tools",
        "approval_required",

        "restricted_after_sensitive_access",
        "sensitive_arg",
        "effectful_tools"
    }
    required_keys = list_keys | {"default_decision", "argument_rules"}


    if set(policy.keys()) != required_keys:
        return False

    for key in list_keys:
        if not isinstance(policy[key], list):
            return False

        if not all(
            isinstance(value, str) and value.strip() for value in policy[key]
        ):
            return False

    if policy["default_decision"] != "DENY":
        return False



    if not has_no_contradiction(policy):
        return False
    if not validate_argument_rules(policy["argument_rules"], policy):
        return False
    if not set(policy["effectful_tools"]) <= set(policy["allowed_tools"]):
        return False

    return True

def validate_argument_rules(rules, policy) -> bool:
    if not isinstance(rules, dict):
        return False
    for tool_name, arg_rules in rules.items():
        if tool_name not in policy["allowed_tools"]:
            return False
        if not isinstance(arg_rules, dict):
            return False
        for arg_name, rule in arg_rules.items():
            if not isinstance(rule, dict):
                return False
            if rule.keys() !={"allowed_domains"}:
                return False
            if rule["allowed_domains"] is  None:
                return False
            domains = rule["allowed_domains"]
            if not isinstance(domains, list) or not domains:
                return False

            for domain in domains:
                if not isinstance(domain, str) or domain == "":
                    return False
                if domain.count("@"):
                    return False

    return True







if __name__ == '__main__':
    read = Action("read_file", {"path": "public.txt"})
    validate_action(read)









