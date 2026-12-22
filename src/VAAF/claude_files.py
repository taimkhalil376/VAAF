"""Find out which files a shell command means by `config/*`, by a folder, or by a word.

This looks at the disk, so it happens before the firewall decides: the answer is
added to the hook event, and the decision depends only on the event, the policy and
the labels. Files can still change between this look and the command itself.
"""

import glob
import os
import re
from collections.abc import Callable
from fnmatch import fnmatchcase
from pathlib import Path

from .claude_policy import (
    COMMAND_TOOLS,
    EXPANDED_FILES,
    UNCHECKED_FOLDERS,
    WORDS_LOOKED_UP,
    file_words,
    is_plain_word,
)

ADDED = (EXPANDED_FILES, UNCHECKED_FOLDERS, WORDS_LOOKED_UP)
MAX_ENTRIES = 50_000  # per command; more than that is reported as not checked
# Large folders that hold other people's code or data, not the project's secrets.
SKIPPED_FOLDERS = {".git", "node_modules", ".venv", "venv", "__pycache__"}

_WILDCARD = re.compile(r"[*?\[]")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
# Values that only choose among files. They are not files themselves.
_FILTER_OPTION = re.compile(r"--?(?:include|exclude|exclude-dir|name|iname|path|glob|filter|g)(?:=|\s+)\S+", re.IGNORECASE)
_EXCLUDED = re.compile(r"--exclude(?:-dir)?(?:=|\s+)['\"]?([^\s'\"]+)")
# With these, a word could be a file in a folder that is not known here.
_UNKNOWN_FOLDER = re.compile(r"[$~%`]")
_CHANGES_FOLDER = re.compile(r"(?<![\w.-])(?:cd|pushd|set-location|sl)\s+['\"]?([^\s'\";&|]+)", re.IGNORECASE)
# Commands that take whole folders and give the contents away without the names.
_TAKES_FOLDERS = re.compile(
    r"(?<![\w.-])(?:tar|zip|7z|rsync|scp|compress-archive)(?![\w.-])"
    r"|(?<![\w.-])(?:grep|rg)\s(?:[^|;&]*\s)?(?:-[A-Za-z]*h[A-Za-z]*|--no-filename)(?=\s|$)", re.IGNORECASE)


def with_expanded_files(payload: dict, matters: Callable[[str], bool]) -> dict:
    """The hook event, with the files that matter among those its command refers to
    by wildcard or by folder. Whatever the event says about that itself is dropped."""
    if not isinstance(payload, dict) or not isinstance(payload.get("tool_input"), dict):
        return payload
    tool_input = {k: v for k, v in payload["tool_input"].items() if k not in ADDED}
    command, cwd = tool_input.get("command"), payload.get("cwd")
    if payload.get("tool_name") in COMMAND_TOOLS and isinstance(command, str) and isinstance(cwd, str) and cwd:
        try:
            found, unchecked = _expand(command, Path(cwd), payload["tool_name"], matters)
            if Path(cwd).is_dir() and not _UNKNOWN_FOLDER.search(command):
                tool_input[WORDS_LOOKED_UP] = True
        except (OSError, ValueError):
            found, unchecked = [], []  # such as a name that this system does not allow
        if found:
            tool_input[EXPANDED_FILES] = found
        if unchecked:
            tool_input[UNCHECKED_FOLDERS] = unchecked
    return {**payload, "tool_input": tool_input}


def _expand(command: str, cwd: Path, tool: str, matters: Callable[[str], bool]) -> tuple[list[str], list[str]]:
    """The files that matter, and what had too many files to check."""
    powershell = tool == "PowerShell"
    text = _FILTER_OPTION.sub(" ", command)
    folders = [cwd] + [cwd / os.path.expanduser(name) for name in _CHANGES_FOLDER.findall(command)]
    folders = [folder for folder in folders if folder.is_dir()]
    found, budget = [], [MAX_ENTRIES]

    # Bash leaves wildcards in quotes alone, PowerShell does not.
    for word in file_words(text if powershell else _QUOTED.sub(" ", text)):
        if _WILDCARD.search(word):
            for folder in folders:
                # In PowerShell, * also matches names that start with a dot.
                pattern = os.path.join(glob.escape(str(folder)), os.path.expanduser(word))
                for match in glob.iglob(pattern, recursive=True, include_hidden=powershell):
                    budget[0] -= 1
                    if budget[0] < 0:
                        return found, [word]
                    if matters(match) and not os.path.isdir(match):
                        found.append(_shown(match, cwd))

    for word in dict.fromkeys(file_words(command)):
        if is_plain_word(word):
            found += [_shown(str(folder / word), cwd) for folder in folders
                      if (folder / word).is_file() and matters(str(folder / word))]

    if _TAKES_FOLDERS.search(command):
        excluded = _EXCLUDED.findall(command)
        for word in dict.fromkeys(file_words(text)):
            for folder in folders:
                top = folder / os.path.expanduser(word)
                if not _WILDCARD.search(word) and top.is_dir():
                    for path in _walk(top, budget):
                        if path is None:
                            return found, [word]
                        names = (os.path.basename(path), os.path.relpath(path, top).replace("\\", "/"))
                        if matters(path) and not any(fnmatchcase(name, pattern) for pattern in excluded for name in names):
                            found.append(_shown(path, cwd))
    return list(dict.fromkeys(found)), []


def _walk(top: Path, budget: list[int]):
    """The files below a folder, or None once there are too many."""
    for folder, subfolders, files in os.walk(top):
        subfolders[:] = [name for name in subfolders if name not in SKIPPED_FOLDERS]
        for name in files:
            budget[0] -= 1
            if budget[0] < 0:
                yield None
                return
            yield os.path.join(folder, name)


def _shown(path: str, cwd: Path) -> str:
    try:
        return Path(path).relative_to(cwd).as_posix()
    except ValueError:
        return Path(path).as_posix()
