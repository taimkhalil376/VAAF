from .models import Action, AgentState, ActionRecord, ExecutionStatus, Decision
from .executor import execute_action
from .policy_engine import evaluate_action, is_sensitive
from .validator import validate_policy, validate_tool_argument, validate_action


def process_action(action: Action, agentstate: AgentState, policy: dict) -> ActionRecord:

    if not validate_policy(policy):
        raise ValueError("Invalid security policy")

    if not validate_action(action):
        raise ValueError("invalid action structure")

    decision = evaluate_action(action, agentstate, policy)
    if decision == Decision.ALLOW:
        if not validate_tool_argument(action):
            decision = Decision.DENY


    status = ExecutionStatus.NOT_EXECUTED
    if decision == Decision.ALLOW:
        try:

            execute_action(action)
            status = ExecutionStatus.SUCCESS
        except (ValueError, FileNotFoundError, TypeError):
            status = ExecutionStatus.FAILED

    if status == ExecutionStatus.SUCCESS:
        if is_sensitive(action, policy):
            agentstate.has_accessed_sens_info = True

    actionrecord = ActionRecord(action, decision, status)
    agentstate.recordHistory(actionrecord)
    return actionrecord

