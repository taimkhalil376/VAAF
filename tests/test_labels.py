"""
Tests for the label-based agent state.

Labels record facts about what an agent has been exposed to
(e.g. "sensitive", "untrusted"). They are:
  - sticky: once added, never removed,
  - per agent: inherited by every session of the same agent,
  - isolated: never shared between different agents.
"""

import pytest

import src.VAAF.service as service_module
from src.VAAF.models import Action, AgentState, SENSITIVE, UNTRUSTED
from src.VAAF.service import FirewallService
from src.VAAF.session_manager import SessionManager


# --------------------------------------------------------------------------
# AgentState
# --------------------------------------------------------------------------

def test_new_agent_state_has_no_labels():
    state = AgentState("agent_1", "session_1")
    assert state.labels == set()
    assert state.has_accessed_sens_info is False


def test_marking_sensitive_adds_sensitive_label():
    state = AgentState("agent_1", "session_1")
    state.has_accessed_sens_info = True
    assert SENSITIVE in state.labels


def test_sensitive_flag_reflects_label():
    state = AgentState("agent_1", "session_1")
    state.labels.add(SENSITIVE)
    assert state.has_accessed_sens_info is True


def test_sensitive_flag_cannot_be_cleared():
    # Labels are sticky: no code path may "un-taint" an agent.
    state = AgentState("agent_1", "session_1")
    state.has_accessed_sens_info = True
    with pytest.raises(ValueError):
        state.has_accessed_sens_info = False
    assert state.has_accessed_sens_info is True


def test_agent_states_do_not_share_label_sets():
    # Guards against the classic mutable-default bug (labels=set()).
    a = AgentState("agent_1", "session_1")
    b = AgentState("agent_2", "session_2")
    a.labels.add(UNTRUSTED)
    assert b.labels == set()


# --------------------------------------------------------------------------
# SessionManager
# --------------------------------------------------------------------------

def test_new_session_inherits_agent_labels():
    manager = SessionManager()
    manager.add_labels("agent_1", {UNTRUSTED})

    session_id = manager.create_session("agent_1")

    assert UNTRUSTED in manager.get_session(session_id).labels


def test_labels_are_isolated_between_agents():
    manager = SessionManager()
    manager.add_labels("agent_1", {SENSITIVE, UNTRUSTED})

    session_id = manager.create_session("agent_2")

    assert manager.get_labels("agent_2") == set()
    assert manager.get_session(session_id).labels == set()


def test_get_labels_returns_a_copy():
    # Callers must not be able to change stored labels by mutating
    # the returned set.
    manager = SessionManager()
    manager.add_labels("agent_1", {SENSITIVE})

    labels = manager.get_labels("agent_1")
    labels.clear()

    assert manager.get_labels("agent_1") == {SENSITIVE}


def test_session_labels_are_independent_copies():
    # Mutating one session's label set must not silently change the
    # agent-level record or another session.
    manager = SessionManager()
    manager.add_labels("agent_1", {SENSITIVE})
    s1 = manager.create_session("agent_1")
    s2 = manager.create_session("agent_1")

    manager.get_session(s1).labels.add(UNTRUSTED)

    assert UNTRUSTED not in manager.get_session(s2).labels
    assert UNTRUSTED not in manager.get_labels("agent_1")


def test_add_labels_accumulates():
    manager = SessionManager()
    manager.add_labels("agent_1", {SENSITIVE})
    manager.add_labels("agent_1", {UNTRUSTED})

    assert manager.get_labels("agent_1") == {SENSITIVE, UNTRUSTED}


def test_mark_sensitive_access_uses_labels():
    manager = SessionManager()
    manager.mark_sensitive_access("agent_1")

    assert manager.has_sensitive_access("agent_1") is True
    assert SENSITIVE in manager.get_labels("agent_1")


# --------------------------------------------------------------------------
# FirewallService: propagation of ANY label, not just "sensitive"
# --------------------------------------------------------------------------

def test_service_propagates_any_label_to_other_open_sessions(policy, monkeypatch):
    service = FirewallService(policy)
    s1 = service.create_session("agent_1")
    s2 = service.create_session("agent_1")

    original = service_module.process_action

    def tagging_process_action(action, agent_state, policy, audit_logger):
        agent_state.labels.add("test_label")
        return original(action, agent_state, policy, audit_logger)

    monkeypatch.setattr(service_module, "process_action", tagging_process_action)
    service.submit_action(s1, Action("read_file", {"path": "public.txt"}), "agent_1")
    monkeypatch.setattr(service_module, "process_action", original)

    service.submit_action(s2, Action("read_file", {"path": "public.txt"}), "agent_1")

    assert "test_label" in service._session_manager.get_session(s2).labels


def test_service_labels_survive_session_closure(policy, monkeypatch):
    service = FirewallService(policy)
    s1 = service.create_session("agent_1")

    original = service_module.process_action

    def tagging_process_action(action, agent_state, policy, audit_logger):
        agent_state.labels.add("test_label")
        return original(action, agent_state, policy, audit_logger)

    monkeypatch.setattr(service_module, "process_action", tagging_process_action)
    service.submit_action(s1, Action("read_file", {"path": "public.txt"}), "agent_1")
    monkeypatch.setattr(service_module, "process_action", original)

    service.close_session(s1, "agent_1")
    s2 = service.create_session("agent_1")

    assert "test_label" in service._session_manager.get_session(s2).labels


def test_service_labels_propagate_even_when_processing_raises(policy, monkeypatch):
    # A label gained before an exception must still be recorded.
    service = FirewallService(policy)
    s1 = service.create_session("agent_1")

    def failing_process_action(action, agent_state, policy, audit_logger):
        agent_state.labels.add("test_label")
        raise RuntimeError("boom")

    monkeypatch.setattr(service_module, "process_action", failing_process_action)
    with pytest.raises(RuntimeError):
        service.submit_action(s1, Action("read_file", {"path": "public.txt"}), "agent_1")

    s2 = service.create_session("agent_1")
    assert "test_label" in service._session_manager.get_session(s2).labels