
from .models import AgentState
from uuid import uuid4
from .exception import SessionNotFound




class SessionManager:
    def __init__(self):
        self._sessions: dict[str, AgentState] = {}
        self._sensitive_agents: set[str]= set()

    def create_session(self, agent_id: str) -> str:
        session_id = str(uuid4())
        agentstate = AgentState(agent_id, session_id)
        if self.has_sensitive_access(agent_id):
            agentstate.has_accessed_sens_info = True

        self._sessions[session_id] = agentstate
        return session_id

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
        self._sensitive_agents.add(agent_id)

    def has_sensitive_access(self, agent_id: str) -> bool:
        return agent_id in self._sensitive_agents



