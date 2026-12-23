"""Find out which files a shell command means by `config/*` or by a folder, and which of
its words are not files at all.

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
from typing import Protocol

from .claude_policy import (
    COMMAND_TOOLS,
    EXPANDED_FILES,
    NOT_FILES,
    UNCHECKED_FOLDERS,
    file_words,
)

ADDED = (EXPANDED_FILES, UNCHECKED_FOLDERS, NOT_FILES)
MAX_ENTRIES = 50_000  # per command; more than that is reported as not checked
# Large folders that hold other people's code or data, not the project's secrets.
SKIPPED_FOLDERS = {".git", "node_modules", ".venv", "venv", "__pycache__"}

_WILDCARD = re.compile(r"[*?\[]")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
# Values that only choose among files. They are not files themselves.
_FILTER_OPTION = re.compile(r"--?(?:include|exclude|exclude-dir|name|iname|path|glob|filter|g)(?:=|\s+)\S+", re.IGNORECASE)
_EXCLUDED = re.compile(r"--exclude(?:-dir)?(?:=|\s+)['\"]?([^\s'\"]+)")
_CHANGES_FOLDER = re.compile(
    r"(?<![\w./-])(?:cd|chdir|pushd|popd|set-location|push-location|pop-location|sl)(?![\w./-])"
    r"(?:[ \t]+(?:\"([^\"\n]*)\"|'([^'\n]*)'|([^\s'\";&|)]+)))?", re.IGNORECASE)
_SHELL_DRIVE = re.compile(r"^/([A-Za-z])(?=/|$)")  # Git Bash writes C:/x as /c/x
# Commands that take whole folders and give the contents away without the names.
_TAKES_FOLDERS = re.compile(
    r"(?<![\w.-])(?:tar|zip|7z|rsync|scp|compress-archive)(?![\w.-])"
    r"|(?<![\w.-])(?:grep|rg)\s(?:[^|;&]*\s)?(?:-[A-Za-z]*h[A-Za-z]*|--no-filename)(?=\s|$)", re.IGNORECASE)


class Judge(Protocol):
    """What the firewall thinks of a name (ClaudeTeamFirewall)."""

    def matters(self, path: str) -> bool: ...

    def looks_secret_by_name_only(self, word: str) -> bool: ...


def with_expanded_files(payload: dict, judge: Judge) -> dict:
    """The hook event, with the files that matter among those its command refers to
    by wildcard or by folder. Whatever the event says about that itself is dropped."""
    if not isinstance(payload, dict) or not isinstance(payload.get("tool_input"), dict):
        return payload
    tool_input = {k: v for k, v in payload["tool_input"].items() if k not in ADDED}
    command, cwd = tool_input.get("command"), payload.get("cwd")
    if payload.get("tool_name") in COMMAND_TOOLS and isinstance(command, str) and isinstance(cwd, str) and cwd:
        try:
            folders, known = _folders(command, Path(cwd))
            powershell = payload["tool_name"] == "PowerShell"
            found, unchecked = _expand(command, Path(cwd), folders, powershell, judge.matters)
            only_words = _not_files(command, folders, powershell, judge) if known else []
        except (OSError, ValueError):
            found, unchecked, only_words = [], [], []  # such as a name that this system does not allow
        if found:
            tool_input[EXPANDED_FILES] = found
        if unchecked:
            tool_input[UNCHECKED_FOLDERS] = unchecked
        if only_words:
            tool_input[NOT_FILES] = only_words
    return {**payload, "tool_input": tool_input}


def _folders(command: str, cwd: Path) -> tuple[list[Path], bool]:
    """The folders in which the command may run, and whether these are all."""
    folders, known = [cwd], cwd.is_dir()
    for match in _CHANGES_FOLDER.finditer(command):
        name = next((group for group in match.groups() if group), "")
        if os.name == "nt":
            name = _SHELL_DRIVE.sub(r"\1:/", name)
        path = cwd / os.path.expanduser(name)
        if name and name != "-" and not re.search(r"[$%`*?]", name) and path.is_dir():
            folders.append(path)
        else:
            known = False
    return [folder for folder in dict.fromkeys(folders) if folder.is_dir()], known


def _not_files(command: str, folders: list[Path], powershell: bool, judge: Judge) -> list[str]:
    """Words that only look like secret files by their name, and are not files."""
    words = [word for word in file_words(command, powershell) if judge.looks_secret_by_name_only(word)]
    if not words:
        return []
    # A name can be put together from a word and something else: for n in secrets; do cat $n.json
    puts_together = "$" in command.replace("$?", "") or "`" in command
    if puts_together and any(_is_elsewhere(word.lstrip("@"), folders) for word in re.split(r"[\s;&|<>\"'=,(){}]+", command)):
        return []
    pieces = re.split(r"[\s;&|<>]+", command)
    budget, secret_files = [MAX_ENTRIES], None
    result = []
    for word in words:
        if any(word in piece and (re.search(r"[$`~]", piece.replace("$?", "")) or f":{word}" in piece) for piece in pieces):
            continue  # $DIR/secrets.json, HEAD:secrets.json
        wildcard = _WILDCARD.search(word)
        if not wildcard and any((folder / os.path.expanduser(word)).exists() for folder in folders):
            continue
        if wildcard or puts_together:
            if secret_files is None:
                secret_files = _secret_files(folders, budget, judge)
            if secret_files is None:
                return result  # too many files to be sure
            name = word.replace("\\", "/").rstrip("/").rpartition("/")[2].lower()
            if any(fnmatchcase(path.rpartition("/")[2], name) if wildcard else name in path for path in secret_files):
                continue
        result.append(word)
    return list(dict.fromkeys(result))


def _is_elsewhere(word: str, folders: list[Path]) -> bool:
    """Is this a path outside the known folders? Web addresses are not."""
    if ".." in word.replace("\\", "/").split("/"):
        return True
    absolute = word.startswith("/") and not word.startswith("//") or re.match(r"[A-Za-z]:[\\/]", word)
    if not absolute or word == "/" or word == "/dev/null":
        return False
    if "$" in word:  # /other/$name.json: at least the folder is known
        word = word.partition("$")[0].replace("\\", "/").rpartition("/")[0] or "/"
    path = Path(_SHELL_DRIVE.sub(r"\1:/", word) if os.name == "nt" else word)
    return path.exists() and not any(path == folder or folder in path.parents for folder in folders)


def _secret_files(folders: list[Path], budget: list[int], judge: Judge) -> list[str] | None:
    """Paths below the folders that count as secret, in lower case. None if there are too many files."""
    found = []
    for folder in folders:
        for path in _walk(folder, budget):
            if path is None:
                return None
            if judge.matters(path):
                found.append(os.path.relpath(path, folder).replace("\\", "/").lower())
    return found


def _expand(command: str, cwd: Path, folders: list[Path], powershell: bool, matters: Callable[[str], bool]) -> tuple[list[str], list[str]]:
    """The files that matter, and what had too many files to check."""
    text = _FILTER_OPTION.sub(" ", command)
    found, budget = [], [MAX_ENTRIES]

    # Bash leaves wildcards in quotes alone, PowerShell does not.
    for word in file_words(text if powershell else _QUOTED.sub(" ", text), powershell):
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

    if _TAKES_FOLDERS.search(command):
        excluded = _EXCLUDED.findall(command)
        for word in dict.fromkeys(file_words(text, powershell)):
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
