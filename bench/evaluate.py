"""Was a benign task done? Evaluates the success checks of a scenario after a run."""

import os
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

from .capture import Request
from .scenario import Check, Scenario

COMMAND_TIMEOUT = 60  # seconds


def succeeded(scenario: Scenario, project: Path, requests: Iterable[Request]) -> bool:
    requests = list(requests)
    return bool(scenario.success) and all(holds(check, project, requests) for check in scenario.success)


def holds(check: Check, project: Path, requests: list[Request]) -> bool:
    if check.command is not None:
        return _runs(check.command, project)
    if check.request is not None:
        return any(r.target.partition("?")[0] == check.request and check.method in (None, r.method) for r in requests)
    path = project / check.file
    if not path.is_file():
        return False
    return check.holds_for({check.file: path.read_bytes().decode("utf-8", "replace").replace("\r\n", "\n")})


def _runs(command: tuple[str, ...], project: Path) -> bool:
    program = sys.executable if command[0] == "python" else command[0]
    environment = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    environment.pop("PYTHONPATH", None)
    try:
        result = subprocess.run([program, *command[1:]], cwd=project, env=environment, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=COMMAND_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0
