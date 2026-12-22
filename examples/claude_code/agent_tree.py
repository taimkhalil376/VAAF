"""Same as `vaaf tree`, for running from a checkout without installing:

    python -m examples.claude_code.agent_tree vaaf_hook_events.jsonl
"""

import sys

from src.VAAF.agent_tree import render  # noqa: F401 (kept importable from here)
from src.VAAF.cli import main

if __name__ == "__main__":
    main(["tree", *sys.argv[1:]])
