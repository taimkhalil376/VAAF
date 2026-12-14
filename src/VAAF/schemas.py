from pydantic import BaseModel, ConfigDict, Field
from typing import Any
from .models import (
    Decision,
    Decision_Reason,
    ExecutionStatus,
    AuditStatus,
    BranchStatus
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
class ForkRequest(BaseModel):
    parent_id: str = Field(min_length=1)
    n: int = Field(ge=1, le=64)
    model_config = ConfigDict(strict=True, extra="forbid")


class ForkResponse(BaseModel):
    branch_ids: list[str]


class DecideRequest(BaseModel):
    target_id: str = Field(min_length=1)
    method: str
    host: str
    path: str
    body: str = ""
    model_config = ConfigDict(strict=True, extra="forbid")


class DecideResponse(BaseModel):
    decision: Decision
    reason: Decision_Reason
    decision_id: str | None


class OutcomeRequest(BaseModel):
    succeeded: bool
    model_config = ConfigDict(strict=True, extra="forbid")


class ReleasedAction(BaseModel):
    tool: str
    arguments: dict[str, Any]


class CommitResponse(BaseModel):
    released: list[ReleasedAction]


class BranchResponse(BaseModel):
    status: BranchStatus
    labels: list[str]