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
# These can start helpers too, but never say which ones or of what type.
INDIRECT_SPAWN_TOOLS = ("Skill", "Workflow")
# The session's task list is shared by all its agents.
TASK_WRITE_TOOLS = ("TaskCreate", "TaskUpdate")
TASK_READ_TOOLS = ("TaskGet", "TaskList", "TaskUpdate")
SHELL_TOOLS = ("Bash", "PowerShell")
# Tools whose "command" is run by a shell. Monitor is not in SHELL_TOOLS because
# it can also open a WebSocket, so a sensitive agent may not use it at all.
COMMAND_TOOLS = (*SHELL_TOOLS, "Monitor")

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


_WINDOWS_DRIVE = re.compile(r"[A-Za-z]:")
_POSIX_DRIVE = re.compile(r"^/(?:mnt/|cygdrive/)?([A-Za-z])(?=/|$)")


def normalize_path(path: str, cwd: str | None = None) -> str:
    """One spelling per file: `C:\\p\\a.txt`, `/c/p/a.txt` (Git Bash), `/mnt/c/p/a.txt`
    (WSL) and, with cwd `C:\\p`, `a.txt` all become `c:/p/a.txt`."""
    path = _POSIX_DRIVE.sub(r"\1:", path.replace("\\", "/"))
    if cwd and not _WINDOWS_DRIVE.match(path):
        if not path.startswith("/"):
            path = posixpath.join(normalize_path(cwd), path)
        elif _WINDOWS_DRIVE.match(cwd) and not path.startswith("//"):
            path = cwd[:2] + path  # `\p\a.txt` is relative to the current drive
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
    if tool in COMMAND_TOOLS:
        return shell_words(tool_input.get("command"))
    return paths_in(tool, tool_input, READ_PATH_FIELDS)


def write_paths(tool: str, tool_input: dict) -> list[str]:
    return paths_in(tool, tool_input, WRITE_PATH_FIELDS)


# PowerShell also accepts typographic quotes (\u2018 \u2019 \u201c \u201d).
_SHELL_SPLIT = re.compile(r"[\s;&|<>$`(){}'\"=,\u2018\u2019\u201c\u201d]+")


def shell_words(command) -> list[str]:
    """Every word of a Bash or PowerShell command that could name a file.

    Splits on spaces and shell punctuation, so `cat<.env` and `$(cat .env)` expose
    `.env`. A path can also be glued to other text (`@.env`, `-T.env`,
    `HEAD:.env`, `.env*`), so those parts are returned as well as the whole word.
    Obfuscated names are missed."""
    if not isinstance(command, str):
        return []
    words = []
    for piece in _SHELL_SPLIT.split(command):
        words.append(piece)
        words.extend(re.split("[@:]", piece))
        if piece.startswith("-"):
            words.append(piece[2:])
        words.append(piece.rstrip("*?"))
    return [word for word in dict.fromkeys(words) if word]


_UNCERTAIN_LOCATION = re.compile(
    r"[$~%]|(?<![\w.-])(?:cd|chdir|sl|pushd|popd|(?:set|push|pop)-location)\b|(?<!\w)-C\b",
    re.IGNORECASE,
)


def location_is_uncertain(command) -> bool:
    """True if a command changes directory or uses variables or `~`, so its paths
    cannot be resolved from the working directory alone."""
    return isinstance(command, str) and _UNCERTAIN_LOCATION.search(command) is not None


_MENTION = re.compile(r'(?<!\S)@(?:"([^"\n]+)"|(\S+))')
_LINE_RANGE = re.compile(r"#L?\d+(?:-L?\d+)?$")


def mentioned_paths(prompt) -> list[str]:
    """Files a prompt attaches with `@path` or `@"path"`. Claude Code reads these
    itself, without a tool call."""
    if not isinstance(prompt, str):
        return []
    paths = []
    for quoted, plain in _MENTION.findall(prompt):
        path = quoted or plain
        paths += [path, path.rstrip(".,;:!?)'\"")]
    return [p for p in dict.fromkeys(_LINE_RANGE.sub("", p) for p in paths) if p]


_SEARCH_COMMAND = re.compile(r"(?<![\w-])(?:[efz]?grep|rg|ag|ack|findstr|select-string|sls)\b", re.IGNORECASE)
# A search result starts with its file: `path:12:text`, or `path-12-text` for
# context lines. Spaces are only accepted in paths that start like a path, so
# that ordinary matched text is not mistaken for one.
_RESULT_PATH = r"^((?:[A-Za-z]:[\\/]|\.{0,2}[\\/])[^:\n]+?|[^\s:()]+?)"
_RESULT_LINES = (re.compile(_RESULT_PATH + ":", re.MULTILINE), re.compile(_RESULT_PATH + r"-\d+-", re.MULTILINE))


def search_result_paths(tool: str, tool_input: dict, response) -> list[str]:
    """Files whose lines appear in the output of Grep or a shell search. A search
    over a folder does not name them in its input."""
    if tool == "Grep":
        output = response.get("content") if isinstance(response, dict) else response
    elif tool in SHELL_TOOLS and _SEARCH_COMMAND.search(str(tool_input.get("command"))):
        output = response.get("stdout") if isinstance(response, dict) else response
    else:
        return []
    if not isinstance(output, str):
        return []
    return list(dict.fromkeys(path for pattern in _RESULT_LINES for path in pattern.findall(output)))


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
    if tool in SHELL_TOOLS:
        if is_allowed_bash(tool_input.get("command"), policy):
            return None
        return f"{tool} commands could send data out (only plain allowed commands are permitted)"
    if tool in SPAWN_TOOLS and tool_input.get("isolation") == "remote":
        return "a remote helper runs outside this session, where VAAF cannot follow it"
    if tool in policy["local_tools"]:
        return None
    return f"{tool} is not a known local tool"
