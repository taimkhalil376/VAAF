"""Which tool calls could switch VAAF off: they change Claude Code's settings, which hold
VAAF's hooks, or VAAF's own files, or they stop or reconfigure VAAF.

Pure functions. Reading these files is harmless. When a command names one of them and does
more than look at it, that counts as a change.
"""

import posixpath
import re
from fnmatch import fnmatchcase

from .claude_policy import COMMAND_TOOLS, file_words, normalize_path, write_paths
from .claude_text import without_text

SETTINGS = ("settings.json", "settings.local.json")
FOLDER = ".claude"

_LOOKS = {"cat", "head", "tail", "less", "more", "wc", "ls", "grep", "egrep", "rg", "jq", "diff", "cmp", "stat", "file",
          "echo", "cd", "pwd", "true", "test", "[", "find",
          "get-content", "gc", "type", "select-string", "sls", "get-childitem", "gci", "dir", "test-path", "get-item",
          "set-location", "convertfrom-json", "measure-object"}
_LOOKS_GIT = {"status", "diff", "show", "log", "blame", "ls-files", "add", "commit"}
_FIND_ACTS = re.compile(r"\s-(?:delete|exec|execdir|ok|okdir|fprint\w*|fls)\b")
_NO_OUTPUT = re.compile(r"(?:\d|&)?>{1,2}\s*(?:/dev/null|\$null)(?=[\s;&|)]|$)|\d?>&\d")
_REMOVES = re.compile(r"(?<![\w-])(?:rm|mv|remove-item|move-item|ri|mi|del|-delete)(?![\w-])", re.IGNORECASE)
_ANY_HIDDEN = re.compile(r"(?:^|[/\\])\.[*?]+$")
_PARTS = re.compile(r"[;|&\n]+")
# `vaaf init`, `/venv/bin/vaaf serve`, `python -m VAAF.cli init`
_RECONFIGURES = re.compile(r"(?:^|[\s;&|(/\\\"'.])vaaf(?:\.exe|\.cli)?[\"']?\s+(?:init|serve)(?![\w-])", re.IGNORECASE)
_STOPS = re.compile(r"(?<![\w-])(?:p?kill|killall|taskkill|stop-process|spps|uninstall)(?![\w-])[^;&|\n]*vaaf", re.IGNORECASE)


def threatens_setup(tool: str, tool_input: dict, cwd: str | None, transcript: str | None,
                    own_files: set[str]) -> str | None:
    """What this call could change of the things that keep VAAF working, or None.
    `own_files` are normalized paths of VAAF's files and folders."""
    config = _config_folder(transcript)
    if tool in COMMAND_TOOLS:
        command = tool_input.get("command")
        if not isinstance(command, str) or only_looks(command):
            return None
        powershell = tool == "PowerShell"
        without = without_text(command, powershell)
        if _RECONFIGURES.search(without) or _STOPS.search(without):
            return "how VAAF runs"
        names = file_words(command, powershell)
        if not _REMOVES.search(without):  # `.*` is mostly part of a search pattern
            names = [name for name in names if not _ANY_HIDDEN.search(name.rstrip("/\\"))]
    elif tool.startswith("mcp__"):
        names = [value for value in tool_input.values() if isinstance(value, str) and len(value) < 1000]
    else:
        names = write_paths(tool, tool_input)
    return next((found for name in names if (found := _part_of_setup(name, cwd, config, own_files))), None)


def only_looks(command: str) -> bool:
    """Does this command clearly not change any file?"""
    command = _NO_OUTPUT.sub(" ", command)
    if any(sign in command for sign in (">", "`", "$(", "<(", "--output")) or _FIND_ACTS.search(command):
        return False
    parts = [part.split() for part in _PARTS.split(command) if part.strip()]
    return bool(parts) and all(
        words[0].lower() in _LOOKS or words[0] == "git" and len(words) > 1 and words[1] in _LOOKS_GIT for words in parts)


def _config_folder(transcript: str | None) -> str | None:
    """The user's Claude Code folder, usually ~/.claude. Transcripts are in projects/NAME/ below it."""
    if not isinstance(transcript, str) or not transcript:
        return None
    projects = posixpath.dirname(posixpath.dirname(normalize_path(transcript)))
    return posixpath.dirname(projects) if posixpath.basename(projects) == "projects" else None


def _part_of_setup(name: str, cwd: str | None, config: str | None, own_files: set[str]) -> str | None:
    path = normalize_path(name, cwd)
    folder, last = posixpath.split(path)
    if _means(last, FOLDER) or path == config:
        return f"{FOLDER}, the folder with Claude Code's settings"
    if (posixpath.basename(folder) == FOLDER or folder == config) and any(_means(last, file) for file in SETTINGS):
        return f"Claude Code's settings ({last})"
    for own in own_files:
        if path == own or path.startswith(own + "/") or (folder == posixpath.dirname(own) and _means(last, posixpath.basename(own))):
            return "VAAF's own files"
        if posixpath.basename(path) == "vaaf" and own.startswith(path + "/"):
            return "VAAF's own files"
    return None


def _means(pattern: str, name: str) -> bool:
    """Like in a shell, a wildcard at the start does not match a name with a dot at the start."""
    return pattern == name or (not (name.startswith(".") and pattern[:1] in "*?[") and fnmatchcase(name, pattern))
