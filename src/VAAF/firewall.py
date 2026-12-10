from .models import Action, AgentState, ActionRecord, ExecutionStatus, Decision, Decision_Reason, PolicyDecision
from .executor import execute_action
from .policy_engine import evaluate_action, is_sensitive
from .validator import validate_policy, validate_tool_argument, validate_action
from .audit import AuditLogger, create_audit_event


def process_action(action: Action, agentstate: AgentState, policy: dict, audit_logger: AuditLogger | None = None) -> ActionRecord:

    sensitive_state_before = agentstate.has_accessed_sens_info


    if not validate_policy(policy):
        raise ValueError("Invalid security policy")

    if not validate_action(action):
        raise ValueError("invalid action structure")

    policy_decision = evaluate_action(action, agentstate, policy)


    if policy_decision.decision == Decision.ALLOW:
        if not validate_tool_argument(action):
            policy_decision = PolicyDecision(Decision.DENY, Decision_Reason.INVALID_ARGUMENTS)


    status = ExecutionStatus.NOT_EXECUTED
    if policy_decision.decision == Decision.ALLOW:
        try:

            execute_action(action)
            status = ExecutionStatus.SUCCESS
        except (ValueError, FileNotFoundError, TypeError):
            status = ExecutionStatus.FAILED

    if status == ExecutionStatus.SUCCESS:
        if is_sensitive(action, policy):
            agentstate.has_accessed_sens_info = True

    actionrecord = ActionRecord(action, policy_decision, status)
    agentstate.recordHistory(actionrecord)

    if audit_logger is not None:
        event = create_audit_event(actionrecord, agentstate, sensitive_state_before)
        audit_logger.log(event)



    return actionrecord

