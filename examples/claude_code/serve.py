"""Same as `vaaf serve`, for running from a checkout without installing:

    python -m examples.claude_code.serve [--enforce]
"""

import sys

from src.VAAF.cli import main

if __name__ == "__main__":
    main(["serve", *sys.argv[1:]])
