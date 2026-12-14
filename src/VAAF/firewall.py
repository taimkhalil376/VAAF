from .audit import AuditLogger, create_audit_event, create_rejection_event
from .executor import execute_action
from .models import (
    SENSITIVE,
    Action,
    ActionRecord,
    AgentState,
    AuditStatus,
    Decision,
    Decision_Reason,
    ExecutionStatus,
    PolicyDecision,
)
from .policy_engine import check_argument_rules, evaluate_action, is_sensitive
from .validator import validate_action, validate_policy, validate_tool_argument


def decide(action: Action, agentstate: AgentState, policy: dict, *, in_branch: bool = False) -> PolicyDecision:
    if not validate_action(action):
        raise ValueError("Invalid action structure")

    policy_decision = evaluate_action(action, agentstate, policy)

    if policy_decision.decision == Decision.ALLOW:
        if not validate_tool_argument(action):
            return PolicyDecision(Decision.DENY, Decision_Reason.INVALID_ARGUMENTS)
        if not check_argument_rules(action, policy):
            return PolicyDecision(Decision.DENY, Decision_Reason.ARGUMENT_NOT_PERMITTED)
        if in_branch and action.tool in policy["effectful_tools"]:
            return PolicyDecision(Decision.HOLD, Decision_Reason.HELD_FOR_COMMIT)

    return policy_decision


def record_outcome(action: Action, agentstate: AgentState, policy: dict, status: ExecutionStatus) -> None:
    if status == ExecutionStatus.SUCCESS and is_sensitive(action, policy):
        agentstate.labels.add(SENSITIVE)


def process_action(action: Action, agentstate: AgentState, policy: dict, audit_logger: AuditLogger | None = None, in_branch: bool = False) -> ActionRecord:

    sensitive_state_before = agentstate.has_accessed_sens_info


    if not validate_policy(policy):
        raise ValueError("Invalid security policy")

    if not validate_action(action):
        if audit_logger is not None:
            event = create_rejection_event(agentstate, Decision_Reason.INVALID_ACTION_STRUCTURE)
            try:
                audit_logger.log(event)
            except OSError:
                raise ValueError("Invalid action structure; audit logging failed") from None

        raise ValueError("Invalid action structure")

    policy_decision = decide(action, agentstate, policy ,in_branch=in_branch)

    status = ExecutionStatus.NOT_EXECUTED
    if policy_decision.decision == Decision.HOLD:
        status = ExecutionStatus.HELD


    elif policy_decision.decision == Decision.ALLOW:
        try:

            execute_action(action)
            status = ExecutionStatus.SUCCESS
        except (ValueError, FileNotFoundError, TypeError):
            status = ExecutionStatus.FAILED

    record_outcome(action, agentstate, policy, status)

    actionrecord = ActionRecord(action, policy_decision, status)
    agentstate.recordHistory(actionrecord)

    if audit_logger is not None:
        try:
            event = create_audit_event(actionrecord, agentstate, sensitive_state_before)
            audit_logger.log(event)
            actionrecord.audit_status = AuditStatus.SUCCESS
        except OSError:
            actionrecord.audit_status = AuditStatus.FAILED



    return actionrecord

