
from .models import AgentState, SENSITIVE
from uuid import uuid4
from .exception import SessionNotFound




class SessionManager:
    def __init__(self):
        self._sessions: dict[str, AgentState] = {}
        self._agent_labels: dict[str, set[str]] = {}

    def create_session(self, agent_id: str) -> str:
        session_id = str(uuid4())
        agentstate = AgentState(agent_id, session_id)
        agentstate.labels |= self.get_labels(agent_id)

        self._sessions[session_id] = agentstate
        return session_id

    def add_labels(self, agent_id: str, labels: set[str]) -> None:
        self._agent_labels.setdefault(agent_id, set()).update(labels)

    def get_labels(self, agent_id: str) -> set[str]:
        return set(self._agent_labels.get(agent_id, set()))

    def get_session(self, session_id: str) -> AgentState:
        try:
            return self._sessions[session_id]
        except KeyError:
            raise SessionNotFound("Session not found") from None

    def close_session(self, session_id: str) -> None:
        try:
            del self._sessions[session_id]
        except KeyError:
            raise SessionNotFound("Session not found") from None

    def get_owned_session(self,
                          session_id: str,
                          agent_id: str
                          ) -> AgentState:
        current_agent_state = self.get_session(session_id)
        if not current_agent_state.agent_id == agent_id:
            raise PermissionError(f"Session access denied!")

        return current_agent_state

    def mark_sensitive_access(self, agent_id: str) -> None:
        self.add_labels(agent_id, {SENSITIVE})

    def has_sensitive_access(self, agent_id: str) -> bool:
        return SENSITIVE in self.get_labels(agent_id)



