from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import (
    HTTPBearer,
    HTTPAuthorizationCredentials
)

from .service import FirewallService
from .schemas import SessionResponse, ActionRequest, ActionResponse
from .models import Action
from .exception import SessionNotFound


def create_app(
    service: FirewallService,
    api_keys: dict[str, str]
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
            record = service.submit_action(session_id, Action(request.tool, request.arguments), agent_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Malformed action structure")
        except SessionNotFound:
            raise HTTPException(status_code=404, detail="Unknown session")
        except PermissionError:
            raise HTTPException(status_code=403, detail="Forbidden Access")

        return ActionResponse(decision= record.policy_decision.decision, reason=record.policy_decision.reason, execution_status=record.executionstatus, audit_status= record.audit_status)







    return app