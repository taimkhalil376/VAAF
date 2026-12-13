import pytest
from uuid import UUID

from src.VAAF.exception import SessionNotFound
from src.VAAF.session_manager import SessionManager
from src.VAAF.models import AgentState


@pytest.fixture
def manager():
    return SessionManager()


def test_create_session(manager):
    session_id = manager.create_session("agent1")

    assert isinstance(session_id, str)
    assert isinstance(manager.get_session(session_id), AgentState)


def test_session_id_is_valid_uuid(manager):
    session_id = manager.create_session("agent1")

    assert UUID(session_id).version == 4


def test_unique_session_ids(manager):
    session_ids = [
        manager.create_session("agent1")
        for _ in range(10)
    ]

    assert len(set(session_ids)) == 10


def test_session_identifiers(manager):
    session_id = manager.create_session("agent1")
    state = manager.get_session(session_id)

    assert state.agent_id == "agent1"
    assert state.session_id == session_id


def test_initial_session_state(manager):
    session_id = manager.create_session("agent1")
    state = manager.get_session(session_id)

    assert state.history == []
    assert state.has_accessed_sens_info is False


def test_session_state_persistence(manager):
    session_id = manager.create_session("agent1")

    state = manager.get_session(session_id)
    state.has_accessed_sens_info = True

    retrieved_state = manager.get_session(session_id)

    assert retrieved_state.has_accessed_sens_info is True
    assert retrieved_state is state


def test_isolation_between_agents(manager):
    session1 = manager.create_session("agent1")
    session2 = manager.create_session("agent2")

    state1 = manager.get_session(session1)
    state2 = manager.get_session(session2)

    state1.has_accessed_sens_info = True

    assert state1.has_accessed_sens_info is True
    assert state2.has_accessed_sens_info is False
    assert state1 is not state2


def test_isolation_between_sessions_of_same_agent(manager):
    session1 = manager.create_session("agent1")
    session2 = manager.create_session("agent1")

    state1 = manager.get_session(session1)
    state2 = manager.get_session(session2)

    state1.has_accessed_sens_info = True

    assert state2.has_accessed_sens_info is False
    assert state1 is not state2


def test_history_isolation(manager):
    session1 = manager.create_session("agent1")
    session2 = manager.create_session("agent1")

    state1 = manager.get_session(session1)
    state2 = manager.get_session(session2)

    assert state1.history is not state2.history


def test_close_session(manager):
    session_id = manager.create_session("agent1")

    manager.close_session(session_id)

    with pytest.raises(SessionNotFound):
        manager.get_session(session_id)


def test_closing_session_does_not_affect_others(manager):
    session1 = manager.create_session("agent1")
    session2 = manager.create_session("agent1")

    manager.close_session(session1)

    assert manager.get_session(session2).session_id == session2


def test_get_unknown_session(manager):
    with pytest.raises(SessionNotFound):
        manager.get_session("nonexistent-session")


def test_close_unknown_session(manager):
    with pytest.raises(SessionNotFound):
        manager.close_session("nonexistent-session")


def test_closed_session_cannot_be_reused(manager):
    old_session = manager.create_session("agent1")
    manager.close_session(old_session)

    new_session = manager.create_session("agent1")

    assert old_session != new_session

    with pytest.raises(SessionNotFound):
        manager.get_session(old_session)

def test_get_owned_session(manager):
    session_id = manager.create_session("agent1")

    state = manager.get_owned_session(session_id, "agent1")

    assert state.agent_id == "agent1"
    assert state.session_id == session_id


def test_get_session_wrong_owner(manager):
    session_id = manager.create_session("agent1")

    with pytest.raises(PermissionError):
        manager.get_owned_session(session_id, "agent2")


def test_get_owned_unknown_session(manager):
    with pytest.raises(SessionNotFound):
        manager.get_owned_session("unknown-session", "agent1")

def test_mark_sensitive_access(manager):
    assert manager.has_sensitive_access("agent1") is False

    manager.mark_sensitive_access("agent1")
    manager.mark_sensitive_access("agent1")

    assert manager.has_sensitive_access("agent1") is True
    assert manager.has_sensitive_access("agent2") is False


def test_new_session_inherits_sensitivity(manager):
    manager.mark_sensitive_access("agent1")

    session_id = manager.create_session("agent1")
    state = manager.get_session(session_id)

    assert state.has_accessed_sens_info is True
    assert state.history == []


def test_sensitivity_persists_after_session_closure(manager):
    session_id = manager.create_session("agent1")

    manager.mark_sensitive_access("agent1")
    manager.close_session(session_id)

    assert manager.has_sensitive_access("agent1") is True

    new_session = manager.create_session("agent1")
    state = manager.get_session(new_session)

    assert state.has_accessed_sens_info is True

from src.VAAF.exception import SessionNotFound, VAAFError
from src.VAAF.session_manager import SessionManager


def test_unknown_session_raises_session_not_found():
    manager = SessionManager()
    with pytest.raises(SessionNotFound):
        manager.get_session("does-not-exist")


def test_closing_unknown_session_raises_session_not_found():
    manager = SessionManager()
    with pytest.raises(SessionNotFound):
        manager.close_session("does-not-exist")


def test_session_not_found_is_not_a_key_error():
    # Guards against someone "simplifying" it back into a KeyError subclass,
    # which would reintroduce the broad-catch problem.
    assert issubclass(SessionNotFound, VAAFError)
    assert not issubclass(SessionNotFound, KeyError)