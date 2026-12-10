from uuid import uuid4
from datetime import datetime, timezone
from dataclasses import asdict

from sympy.physics.units import action

from .models import AuditEvent, ActionRecord, AgentState, Decision_Reason, Decision, ExecutionStatus
import json



def create_audit_event(record: ActionRecord,agentstate: AgentState,sensitive_state_before: bool) -> AuditEvent:
    action_id: str = str(uuid4())
    timestamp: str = datetime.now(timezone.utc).isoformat()
    return AuditEvent(
        action_id=action_id,
        timestamp=timestamp,
        agent_id=agentstate.agent_id,
        session_id=agentstate.session_id,
        tool=record.action.tool,
        decision=record.policy_decision.decision.value,
        reason=record.policy_decision.reason.value,
        execution_status=record.executionstatus.value,
        sensitive_state_before=sensitive_state_before,
        sensitive_state_after=agentstate.has_accessed_sens_info
    )

#we need to log the invalid structured request as well so we add a function that generate a rejected structure.

def create_rejection_event(agentstate: AgentState, reason: Decision_Reason) -> AuditEvent:
    return AuditEvent(action_id=str(uuid4()),
                      timestamp= datetime.now(timezone.utc).isoformat(),
                      agent_id=agentstate.agent_id,
                      session_id=agentstate.session_id,
                      tool="UNKNOWN",
                      decision=Decision.DENY.value,
                      reason=reason.value,
                      execution_status=ExecutionStatus.NOT_EXECUTED.value,
                      sensitive_state_before=agentstate.has_accessed_sens_info,
                      sensitive_state_after=agentstate.has_accessed_sens_info
                      )


class AuditLogger:
    def __init__(self, path: str):
        self.path = path

    def log(self, event: AuditEvent) -> None:
        event_dict = asdict(event)
        event_json = json.dumps(event_dict)
        with open(self.path, "a", encoding='utf-8') as file:
            file.write(event_json + '\n')


