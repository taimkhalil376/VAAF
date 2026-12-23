"""Find out whether a session is a copy ("fork") of one that has seen a secret.

A forked session has an id of its own, and no hook event says where it came from. But its
agent remembers everything, and its transcript starts with the messages of the original,
under the same message ids. Other sessions never share a message id.

This looks at the disk, so it happens before the firewall decides, like claude_files.py:
the answer is added to the hook event. It is needed once per session, at its first tool
call, and only if there is a sensitive session that it could be a copy of.
"""

import re
import time
from pathlib import Path
from typing import Protocol

from .claude_policy import COPIED_FROM

# Claude Code writes the transcript a moment after the first tool call was announced, also
# while a hook is waiting (within 50 ms when measured). Less than the time limit of the hook.
MAX_WAIT = 2.0
_PAUSE = 0.02

# In the text of a message, the quotes would be escaped.
_MESSAGE_ID = re.compile(rb'"uuid": ?"([^"\\]+)"')
_FILE_NAME = re.compile(r"[\w-]+")


class Sessions(Protocol):
    """What the firewall knows about sessions (ClaudeTeamFirewall)."""

    def possible_originals(self, session: str) -> list[str] | None: ...


def with_original_session(payload: dict, sessions: Sessions) -> dict:
    """The hook event, with the sensitive sessions that this session is a copy of. None in
    their place means that this could not be found out. Whatever the event says about that
    itself is dropped."""
    if not isinstance(payload, dict):
        return payload
    payload = {k: v for k, v in payload.items() if k != COPIED_FROM}
    session = payload.get("session_id")
    if payload.get("hook_event_name") != "PreToolUse" or not isinstance(session, str):
        return payload
    possible = sessions.possible_originals(session)
    if possible is None:  # known already
        return payload
    try:
        found = _originals(payload.get("transcript_path"), possible) if possible else []
    except OSError:
        found = None
    return {**payload, COPIED_FROM: found}


def _originals(transcript, possible: list[str]) -> list[str] | None:
    if not isinstance(transcript, str) or not transcript:
        return None
    path = Path(transcript)
    # A session can only be copied while its own transcript exists.
    files = _transcripts(path.parent.parent, possible)
    if not files:
        return []
    copied = _message_ids_when_written(path)
    if not copied:
        return None
    return sorted({session for session, file in files if copied & _message_ids(file)})


def _transcripts(projects: Path, sessions: list[str]) -> list[tuple[str, Path]]:
    """Claude Code has a folder per project, with a file per session. A copy can be in
    another project's folder than its original."""
    try:
        folders = [folder for folder in projects.iterdir() if folder.is_dir()]
    except FileNotFoundError:
        return []
    files = [(s, folder / f"{s}.jsonl") for s in sessions if _FILE_NAME.fullmatch(s) for folder in folders]
    return [(session, file) for session, file in files if file.is_file()]


def _message_ids(file: Path) -> set[bytes]:
    try:
        return set(_MESSAGE_ID.findall(file.read_bytes()))
    except FileNotFoundError:
        return set()


def _message_ids_when_written(file: Path) -> set[bytes]:
    """The copied messages come first, so as soon as there is any id, it can be compared."""
    end = time.monotonic() + MAX_WAIT
    while not (ids := _message_ids(file)) and time.monotonic() < end:
        time.sleep(_PAUSE)
    return ids
