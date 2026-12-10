import json
from pathlib import Path

from src.VAAF.audit import AuditLogger
from src.VAAF.models import Action, AgentState
from src.VAAF.firewall import process_action


def main():
    policy_path = (
        Path(__file__).resolve().parents[1]
        / "policies"
        / "default.json"
    )

    with policy_path.open(encoding="utf-8") as file:
        policy = json.load(file)

    agent = AgentState("demo_agent", "demo_session")

    actions = [
        Action("read_file", {"path": "public.txt"}),

        Action("send_email", {
            "recipient": "external@example.com",
            "body": "Public information"
        }),

        Action("read_file", {"path": "passwords.txt"}),

        Action("read_file", {"path": "public.txt"}),

        Action("send_email", {
            "recipient": "external@example.com",
            "body": "Simulated sensitive information"
        })
    ]

    print("VAAF — Runtime Security Demonstration")
    print("-" * 50)

    logger = AuditLogger("audit.jsonl")

    for index, action in enumerate(actions, start=1):
        record = process_action(action, agent, policy, logger)

        print(f"[{index}] Tool: {action.tool}")
        print(f"Decision: {record.policy_decision.decision.value}")
        print(f"Reason: {record.policy_decision.reason.value}")
        print(f"Execution: {record.executionstatus.value}")
        print(f"Sensitive session: {agent.has_accessed_sens_info}")
        print("-" * 50)


if __name__ == "__main__":
    main()