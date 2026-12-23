"""Record the demo's events again, in real Claude Code with a scripted model (free, no login):

    python -m examples.team_leak.record --claude PATH
"""

import argparse
import json
import os
import shutil
from pathlib import Path

from tests.record_hook_events import record

from .story import FILES, sessions

EVENTS = Path(__file__).with_name("events.json")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m examples.team_leak.record", description="Record the demo's events again.")
    parser.add_argument("--claude", default=os.environ.get("VAAF_CLAUDE_BIN") or shutil.which("claude"), help="the Claude Code program")
    args = parser.parse_args()
    if not args.claude:
        parser.error("Claude Code was not found. Use --claude")
    [events] = record(args.claude, sessions, FILES).values()
    EVENTS.write_text(json.dumps(events, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(events)} events written to {EVENTS}")


if __name__ == "__main__":
    main()
