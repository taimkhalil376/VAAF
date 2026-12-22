from contextlib import contextmanager
from time import perf_counter
from typing import Any

from fastapi import Body, Depends, FastAPI, HTTPException, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .claude_files import with_expanded_files
from .claude_firewall import ClaudeTeamFirewall
from .claude_hooks import HookLog
from .exception import (
    BranchAccessDeniedError,
    BranchNotFoundError,
    BranchStateError,
    DecisionNotFoundError,
    SessionNotFound,
)
from .models import Action, http_action
from .schemas import (
    ActionRequest,
    ActionResponse,
    BranchResponse,
    CommitResponse,
    DecideRequest,
    DecideResponse,
    ForkRequest,
    ForkResponse,
    OutcomeRequest,
    ReleasedAction,
    SessionResponse,
)
from .service import FirewallService


@contextmanager
def vaaf_errors():
    try:
        yield
    except (SessionNotFound, BranchNotFoundError, DecisionNotFoundError):
        raise HTTPException(status_code=404, detail="Not found") from None
    except (BranchAccessDeniedError, PermissionError):
        raise HTTPException(status_code=403, detail="Access denied") from None
    except BranchStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


def create_app(
    service: FirewallService,
    api_keys: dict[str, str],
    hook_log: HookLog | None = None,
    claude_firewall: ClaudeTeamFirewall | None = None,
) -> FastAPI:

    app = FastAPI(title="VAAF")
    trusted_keys = api_keys.copy()
    security = HTTPBearer(auto_error=False)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    def authenticate(
        credentials: HTTPAuthorizationCredentials | None = Depends(security)
    ) -> str:


            if credentials is None:
                raise HTTPException(
                    status_code=401,
                    detail="Invalid or missing credentials",
                    headers={"WWW-Authenticate": "Bearer"}
                )
            token = credentials.credentials
            if  token not in trusted_keys:
                raise HTTPException(
                    status_code=401,
                    detail="Invalid or missing credentials",
                    headers={"WWW-Authenticate": "Bearer"}
                )

            return trusted_keys[token]

    @app.post(
        "/sessions",
        response_model=SessionResponse,
        status_code=201
    )
    def create_session(agent_id: str = Depends(authenticate)) -> SessionResponse:
        session = service.create_session(agent_id)

        return SessionResponse(session_id= session)

    @app.delete("/sessions/{session_id}", status_code=204)
    def close_session(
            session_id: str,
            agent_id: str = Depends(authenticate)
    ):
        try:
            service.close_session(session_id, agent_id)
        except SessionNotFound:
            raise HTTPException(status_code=404, detail="Session not found")
        except PermissionError:
            raise HTTPException(status_code=403, detail="Session access denied")

    @app.post(
        "/sessions/{session_id}/actions",
        response_model=ActionResponse
    )
    def submit_action(
            session_id: str,
            request: ActionRequest,
            agent_id: str = Depends(authenticate)
    ) -> ActionResponse:
        try:
            with vaaf_errors():
                record = service.submit_action(session_id, Action(request.tool, request.arguments), agent_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Malformed action structure") from None


        return ActionResponse(decision= record.policy_decision.decision, reason=record.policy_decision.reason, execution_status=record.executionstatus, audit_status= record.audit_status)

    @app.post("/fork", response_model=ForkResponse, status_code=201)
    def fork(request: ForkRequest, agent_id: str = Depends(authenticate)) -> ForkResponse:
        with vaaf_errors():
            branch_ids = service.fork(request.parent_id, agent_id, request.n)
        return ForkResponse(branch_ids=branch_ids)

    @app.post("/decide", response_model=DecideResponse)
    def decide_endpoint(request: DecideRequest, agent_id: str = Depends(authenticate)) -> DecideResponse:
        try:
            action = http_action(request.method, request.host, request.path, request.body)
        except ValueError:
            raise HTTPException(status_code=422, detail="Malformed HTTP request") from None
        with vaaf_errors():
            verdict, decision_id = service.decide_request(request.target_id, action, agent_id)
        return DecideResponse(decision=verdict.decision, reason=verdict.reason, decision_id=decision_id)

    @app.post("/decisions/{decision_id}/outcome", status_code=204)
    def report_outcome(decision_id: str, request: OutcomeRequest, agent_id: str = Depends(authenticate)) -> None:
        with vaaf_errors():
            service.report_outcome(decision_id, agent_id, request.succeeded)

    @app.post("/branches/{branch_id}/commit", response_model=CommitResponse)
    def commit(branch_id: str, agent_id: str = Depends(authenticate)) -> CommitResponse:
        with vaaf_errors():
            released = service.commit(branch_id, agent_id)
        return CommitResponse(released=[ReleasedAction(tool=a.tool, arguments=a.arguments) for a in released])

    @app.post("/branches/{branch_id}/discard", status_code=204)
    def discard(branch_id: str, agent_id: str = Depends(authenticate)) -> None:
        with vaaf_errors():
            service.discard(branch_id, agent_id)

    @app.get("/branches/{branch_id}", response_model=BranchResponse)
    def branch_info(branch_id: str, agent_id: str = Depends(authenticate)) -> BranchResponse:
        with vaaf_errors():
            status = service.branch_status(branch_id, agent_id)
            labels = service.branch_labels(branch_id, agent_id)
        return BranchResponse(status=status, labels=sorted(labels))

    if hook_log is not None or claude_firewall is not None:
        @app.post("/hooks/claude", response_model=None)
        def claude_hook(
            payload: dict[str, Any] = Body(...),
            principal: str = Depends(authenticate),
        ) -> Response:
            """Receive one Claude Code hook event.

            Without a firewall: log only, always an empty 204.
            With a firewall: an empty 204 means "no objection" (Claude Code's normal
            permission flow continues); a JSON body denies or asks. A non-2xx answer
            counts as a hook failure, which blocks when onFailure is "block".
            """
            try:
                verdict = None
                began = perf_counter()
                if claude_firewall:
                    verdict = claude_firewall.handle(with_expanded_files(payload, claude_firewall.matters))
                handling_ms = (perf_counter() - began) * 1000 if claude_firewall else None
                if hook_log is not None:
                    try:
                        hook_log.record(
                            payload, received_by=principal,
                            verdict=verdict.decision if verdict else None,
                            handling_ms=handling_ms,
                        )
                    except OSError:
                        pass  # a failed log write must never turn a deny into a pass
            except ValueError:
                raise HTTPException(status_code=422, detail="Not a hook event") from None
            body = verdict.response() if verdict else None
            if body is None:
                return Response(status_code=204)
            return JSONResponse(body)



    return app