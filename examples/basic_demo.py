"""
VAAF demo: two scenarios against policies/default.json, in-process (no server).

  1. Exfiltration after a secret read
     An agent may email colleagues, but never outside the company, and after
     it reads a secret it may not email at all, in any session.

  2. Five forked branches, exactly one set of side effects
     The way an egress proxy uses VAAF: five branches each try to open a
     GitHub issue. Every write is HELD, one branch is committed, and only
     that branch's request is released for the proxy to send.

Run from the repository root:  python -m examples.basic_demo
"""

import json
from pathlib import Path

from src.VAAF.audit import AuditLogger
from src.VAAF.models import Action, http_action
from src.VAAF.service import FirewallService

POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "default.json"
AGENT = "demo_agent"
LINE = "-" * 72


def show(label: str, verdict, extra: str = "") -> None:
    decision = verdict.decision.value
    reason = verdict.reason.value
    print(f"  {label:<44} {decision:<8} {reason}{extra}")


def scenario_exfiltration(service: FirewallService) -> None:
    print(LINE)
    print("1. Exfiltration after a secret read")
    print(LINE)

    session = service.create_session(AGENT)

    def submit(label: str, action: Action, target: str = session) -> None:
        record = service.submit_action(target, action, AGENT)
        show(label, record.policy_decision, f"  [{record.executionstatus.value}]")

    internal = Action("send_email", {"recipient": "alice@ourcompany.com", "body": "Status update"})
    external = Action("send_email", {"recipient": "someone@evil.com", "body": "Status update"})

    submit("email a colleague", internal)
    submit("email outside the company", external)
    submit("read passwords.txt", Action("read_file", {"path": "passwords.txt"}))
    submit("email a colleague again", internal)

    fresh = service.create_session(AGENT)
    submit("same email from a brand-new session", internal, target=fresh)

    print()
    print("  The secret read restricts the agent itself, so opening a new")
    print("  session does not reset it.")


def scenario_forked_branches(service: FirewallService) -> None:
    print()
    print(LINE)
    print("2. Five forked branches, exactly one set of side effects")
    print(LINE)

    session = service.create_session("forking_agent")
    branches = service.fork(session, "forking_agent", 5)

    for n, branch in enumerate(branches, start=1):
        # Reads run live: VAAF allows, the proxy forwards, then reports back.
        read = http_action("get", "api.github.com", "/repos/acme/app")
        verdict, decision_id = service.decide_request(branch, read, "forking_agent")
        service.report_outcome(decision_id, "forking_agent", succeeded=True)

        # Writes are held per branch instead of reaching GitHub.
        issue = http_action(
            "post", "api.github.com", "/repos/acme/app/issues", f'{{"title": "attempt {n}"}}'
        )
        verdict, _ = service.decide_request(branch, issue, "forking_agent")
        show(f"branch {n}: open a GitHub issue", verdict)

    winner = branches[2]
    released = service.commit(winner, "forking_agent")

    print()
    print("  commit(branch 3) releases, for the proxy to send:")
    for action in released:
        args = action.arguments
        method = action.tool.removeprefix("http.").upper()
        print(f"    {method} https://{args['host']}{args['path']}  body={args['body']}")
    statuses = [service.branch_status(b, "forking_agent").value for b in branches]
    print(f"  branch statuses: {', '.join(statuses)}")
    print()
    print(f"  Exactly one of five branches' writes is released ({len(released)} request).")


def main() -> None:
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    service = FirewallService(policy, AuditLogger("audit.jsonl"))

    print("VAAF demo (policy: policies/default.json, audit: ./audit.jsonl)")
    scenario_exfiltration(service)
    scenario_forked_branches(service)


if __name__ == "__main__":
    main()