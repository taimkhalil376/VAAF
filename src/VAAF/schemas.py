from pydantic import BaseModel, ConfigDict, Field
from typing import Any
from .models import (
    Decision,
    Decision_Reason,
    ExecutionStatus,
    AuditStatus
)

class ActionRequest(BaseModel):
    tool: str = Field(min_length=1)
    arguments : dict[str, Any]
    model_config = ConfigDict(strict=True, extra= "forbid")

class SessionResponse(BaseModel):
    session_id: str

class ActionResponse(BaseModel):
    decision: Decision
    reason: Decision_Reason
    execution_status: ExecutionStatus
    audit_status: AuditStatus
