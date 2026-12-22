"""Run VAAF for Claude Code hooks.

    export VAAF_HOOK_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    python -m examples.claude_code.serve            # log only, never blocks
    python -m examples.claude_code.serve --enforce  # log and block (policies/claude_code.json)

Listens on 127.0.0.1:8765 only and appends one line per hook event to
vaaf_hook_events.jsonl (or $VAAF_HOOK_LOG). Labels live in memory: after
restarting this server, restart the Claude Code session too.
"""

import argparse
import json
import os
import sys
from pathlib import Path

import uvicorn

from src.VAAF.api import create_app
from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.claude_hooks import HookLog
from src.VAAF.service import FirewallService

ROOT = Path(__file__).resolve().parents[2]


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--enforce", action="store_true", help="block, not just log")
    parser.add_argument("--policy", type=Path, default=ROOT / "policies" / "claude_code.json")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()

    token = os.environ.get("VAAF_HOOK_TOKEN", "")
    if len(token) < 16:
        sys.exit("Set VAAF_HOOK_TOKEN to a random value of at least 16 characters.")

    log_path = os.environ.get("VAAF_HOOK_LOG", "vaaf_hook_events.jsonl")
    firewall = ClaudeTeamFirewall(load(args.policy)) if args.enforce else None
    app = create_app(
        FirewallService(load(ROOT / "policies" / "default.json")),
        {token: "claude_code"},
        hook_log=HookLog(log_path),
        claude_firewall=firewall,
    )
    mode = "ENFORCING" if firewall else "log only"
    print(f"VAAF ({mode}) on http://127.0.0.1:{args.port}/hooks/claude -> {log_path}")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
