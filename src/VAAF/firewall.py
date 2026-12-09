from .models import Action, AgentState, ActionRecord, ExecutionStatus, Decision
from .executor import execute_action
from .policy_engine import evaluate_action, is_sensitive


def process_action(action: Action, agentstate: AgentState, policy: dict) -> ActionRecord:
    decision = evaluate_action(action, agentstate, policy)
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

