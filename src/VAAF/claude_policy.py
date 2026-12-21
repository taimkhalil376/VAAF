"""Pure policy checks for Claude Code tools.

No state, no I/O, no clock: the same tool call, labels and policy always give
the same answer. The stateful part (which agent holds which labels) lives in
claude_firewall.py.
"""

import posixpath
import re
import shlex
from fnmatch import fnmatchcase

POLICY_LIST_KEYS = (
    "sensitive_paths",
    "egress_tools",
    "local_tools",
    "bash_allowed_when_sensitive",
    "mcp_allowed_when_sensitive",
)
DECISIONS = ("deny", "ask")

READ_PATH_FIELDS = {"Read": ("file_path",), "Grep": ("path", "glob"), "NotebookRead": ("notebook_path",)}
WRITE_PATH_FIELDS = {
    "Write": ("file_path",),
    "Edit": ("file_path",),
    "MultiEdit": ("file_path",),
    "NotebookEdit": ("notebook_path",),
}
SPAWN_TOOLS = ("Agent", "Task")

# A command containing any of these could chain, redirect or substitute,
# so it is never treated as one of the allowed commands.
SHELL_METACHARACTERS = set(";&|<>$`(){}\n\r\\")


def validate_claude_policy(policy: dict) -> bool:
    if not isinstance(policy, dict):
        return False
    if set(policy) != set(POLICY_LIST_KEYS) | {"decision"}:
        return False
    for key in POLICY_LIST_KEYS:
        values = policy[key]
        if not isinstance(values, list):
            return False
        if not all(isinstance(v, str) and v.strip() for v in values):
            return False
    if policy["decision"] not in DECISIONS:
        return False
    return set(policy["egress_tools"]).isdisjoint(policy["local_tools"])


def normalize_path(path: str) -> str:
    path = path.replace("\\", "/")
    return posixpath.normpath(path).lower()


def is_sensitive_path(path: str, policy: dict) -> bool:
    """Match a path, and its file name, against the sensitive patterns.
    Case-insensitive, so it errs towards matching."""
    if not isinstance(path, str) or not path.strip():
        return False
    full = normalize_path(path)
    name = posixpath.basename(full)
    for pattern in policy["sensitive_paths"]:
        pattern = pattern.lower()
        if fnmatchcase(name, pattern) or fnmatchcase(full, pattern):
            return True
    return False


def paths_in(tool: str, tool_input: dict, fields: dict) -> list[str]:
    return [
        tool_input[key]
        for key in fields.get(tool, ())
        if isinstance(tool_input.get(key), str) and tool_input[key].strip()
    ]


def read_paths(tool: str, tool_input: dict) -> list[str]:
    """Paths whose contents this call shows to the agent."""
    if tool == "Bash":
        return bash_tokens(tool_input.get("command"))
    return paths_in(tool, tool_input, READ_PATH_FIELDS)


def write_paths(tool: str, tool_input: dict) -> list[str]:
    return paths_in(tool, tool_input, WRITE_PATH_FIELDS)


_BASH_SPLIT = re.compile(r"[\s;&|<>$`(){}'\"=,]+")


def bash_tokens(command) -> list[str]:
    """Every word of a command, split on spaces and shell punctuation, so that
    `cat<.env` and `$(cat .env)` still expose `.env`. Obfuscated names are missed."""
    if not isinstance(command, str):
        return []
    return [piece for piece in _BASH_SPLIT.split(command) if piece]


def is_allowed_bash(command, policy: dict) -> bool:
    """True only for a plain command that starts with an allowed prefix."""
    if not isinstance(command, str) or not command.strip():
        return False
    if any(ch in SHELL_METACHARACTERS for ch in command):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    for prefix in policy["bash_allowed_when_sensitive"]:
        wanted = prefix.split()
        if tokens[: len(wanted)] == wanted:
            return True
    return False


def restriction_for_sensitive(tool: str, tool_input: dict, policy: dict) -> str | None:
    """Why a sensitive agent may not run this tool, or None if it may."""
    if tool in policy["egress_tools"]:
        return f"{tool} can send data out of the machine"
    if tool.startswith("mcp__"):
        if tool in policy["mcp_allowed_when_sensitive"]:
            return None
        return f"MCP tool {tool} can send data to an outside service"
    if tool == "Bash":
        if is_allowed_bash(tool_input.get("command"), policy):
            return None
        return "Bash commands could send data out (only plain allowed commands are permitted)"
    if tool in policy["local_tools"]:
        return None
    return f"{tool} is not a known local tool"
