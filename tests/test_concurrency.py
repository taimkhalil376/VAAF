from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock


from src.VAAF.service import FirewallService
from src.VAAF.models import Action, ExecutionStatus, Decision, Decision_Reason
import src.VAAF.service  as service_module

def test_concurrent_actions_are_serialized(policy, monkeypatch):
    service = FirewallService(policy)
    session_id = service.create_session("agent1")

    action = Action("send_email", {
        "recipient": "test@example.com",
        "body": "Hello"
    })

    first_entered = Event()
    second_entered = Event()
    release_first = Event()

    call_lock = Lock()
    call_count = 0

    original_process_action = service_module.process_action

    def blocking_process_action(action: Action, agent_state, policy, audit_logger):
        nonlocal call_count

        with call_lock:
            call_count += 1
            current_call = call_count

        if current_call == 1:
            first_entered.set()
            assert release_first.wait(timeout=5)
        else:
            second_entered.set()

        return original_process_action(
            action, agent_state, policy, audit_logger
        )

    monkeypatch.setattr(
        service_module,
        "process_action",
        blocking_process_action
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        future1 = executor.submit(
            service.submit_action, session_id, action, "agent1"
        )

        try:
            assert first_entered.wait(timeout=5)

            future2 = executor.submit(
                service.submit_action, session_id, action, "agent1"
            )

            assert not second_entered.wait(timeout=0.2)

        finally:
            release_first.set()

        future1.result(timeout=5)
        future2.result(timeout=5)

    assert call_count == 2

def test_concurrent_actions_doesnt_bypass_restriction( policy, monkeypatch):
    service = FirewallService(policy)
    session_id = service.create_session("agent1")

    sensitive_action = Action("read_file", {
        "path": "passwords.txt"
    })

    email_action = Action("send_email", {
        "recipient": "test@example.com",
        "body": "Hello"
    })

    first_entered = Event()
    second_entered = Event()
    release_first = Event()

    call_lock = Lock()
    call_count = 0

    original_process_action = service_module.process_action

    def blocking_process_action(action, agent_state, policy, audit_logger):
        nonlocal call_count

        with call_lock:
            call_count += 1
            current_call = call_count

        if current_call == 1:
            first_entered.set()
            assert release_first.wait(timeout=5)
        else:
            second_entered.set()

        return original_process_action(
            action, agent_state, policy, audit_logger
        )

    monkeypatch.setattr(
        service_module,
        "process_action",
        blocking_process_action
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        future1 = executor.submit(
            service.submit_action, session_id, sensitive_action , "agent1"
        )

        try:
            assert first_entered.wait(timeout=5)

            future2 = executor.submit(
                service.submit_action, session_id, email_action, "agent1"
            )

            assert not second_entered.wait(timeout=0.2)

        finally:
            release_first.set()

        record1 = future1.result(timeout=5)
        record2 = future2.result(timeout=5)

    assert record1.executionstatus == ExecutionStatus.SUCCESS

    assert record2.policy_decision.decision == Decision.DENY
    assert record2.policy_decision.reason == Decision_Reason.SENSITIVE_SESSION_RESTRICTION
    assert record2.executionstatus == ExecutionStatus.NOT_EXECUTED
    assert call_count == 2
    assert second_entered.is_set()