"""Run VAAF in log-only mode for Claude Code hooks.

    export VAAF_HOOK_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    python -m examples.claude_code.serve

Listens on 127.0.0.1:8765 only and appends one line per hook event to
vaaf_hook_events.jsonl in the current directory. Nothing is blocked.
"""

import json
import os
import sys
from pathlib import Path

import uvicorn

from src.VAAF.api import create_app
from src.VAAF.claude_hooks import HookLog
from src.VAAF.service import FirewallService

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    token = os.environ.get("VAAF_HOOK_TOKEN", "")
    if len(token) < 16:
        sys.exit("Set VAAF_HOOK_TOKEN to a random value of at least 16 characters.")
    policy = json.loads((ROOT / "policies" / "default.json").read_text(encoding="utf-8"))
    log_path = os.environ.get("VAAF_HOOK_LOG", "vaaf_hook_events.jsonl")
    app = create_app(FirewallService(policy), {token: "claude_code"}, hook_log=HookLog(log_path))
    print(f"VAAF log-only hooks on http://127.0.0.1:8765/hooks/claude -> {log_path}")
    uvicorn.run(app, host="127.0.0.1", port=8765, log_level="warning")


if __name__ == "__main__":
    main()
