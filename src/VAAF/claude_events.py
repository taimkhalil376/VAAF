"""What happens with a hook event, however it reached VAAF: over HTTP from Claude Code
(api.py) or by a call from an app built with the Claude Agent SDK (agent_sdk.py)."""

from time import perf_counter

from .claude_files import with_expanded_files
from .claude_firewall import ClaudeTeamFirewall, HookVerdict
from .claude_forks import with_original_session
from .claude_hooks import HookLog


def handle_event(payload: dict, firewall: ClaudeTeamFirewall | None, log: HookLog | None,
                 received_by: str) -> HookVerdict | None:
    """Decide about the event and log it. None without a firewall.
    Raises ValueError if it is not a hook event."""
    verdict = handling_ms = None
    if firewall is not None:
        began = perf_counter()
        verdict = firewall.handle(with_original_session(with_expanded_files(payload, firewall), firewall))
        handling_ms = (perf_counter() - began) * 1000
    if log is not None:
        try:
            log.record(payload, received_by=received_by, verdict=verdict.decision if verdict else None,
                       handling_ms=handling_ms)
        except OSError:
            pass  # a failed log write must never turn a deny into a pass
    return verdict
