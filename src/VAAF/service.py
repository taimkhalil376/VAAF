from .models import Action, ActionRecord
from .session_manager import SessionManager
from .firewall import process_action
from .audit import AuditLogger
from .validator import validate_policy
from copy import deepcopy
from threading import Lock





class FirewallService:
    def __init__(self, policy: dict, audit_logger: AuditLogger | None = None):
        if not validate_policy(policy):
            raise ValueError("Invalid security policy")
        self._policy = deepcopy(policy)
        self._session_manager = SessionManager()
        self._audit_logger = audit_logger
        self._lock = Lock()

    def create_session(self, agent_id: str) ->str:
        with self._lock:
            return self._session_manager.create_session(agent_id)

    def submit_action(self, session_id: str, action: Action, agent_id: str) -> ActionRecord:
        with self._lock:
            agent_state = self._session_manager.get_owned_session(session_id, agent_id)
            if self._session_manager.has_sensitive_access(agent_id):
                agent_state.has_accessed_sens_info = True
            try:
                return process_action(
                    action,
                    agent_state,
                    self._policy,
                    self._audit_logger
                )
            finally:
                if agent_state.has_accessed_sens_info:
                    self._session_manager.mark_sensitive_access(agent_id)



    def close_session(self, session_id: str, agent_id: str) -> None:
        with self._lock:
            self._session_manager.get_owned_session(session_id, agent_id)


            self._session_manager.close_session(session_id)




