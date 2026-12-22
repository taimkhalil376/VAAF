"""Add VAAF's hooks to a Claude Code settings file, and leave everything else alone."""

import json
import os
from copy import deepcopy
from pathlib import Path

DEFAULT_PORT = 8765
HOOK_PATH = "/hooks/claude"
TOKEN_VARIABLE = "VAAF_HOOK_TOKEN"

LOG_EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure", "SubagentStart", "SubagentStop")
# Files attached to a prompt with @path are only visible here.
ENFORCE_EVENTS = ("UserPromptSubmit", *LOG_EVENTS)
# Nothing may get past these while VAAF is unreachable. Needs Claude Code 2.1.295.
BLOCK_ON_FAILURE = ("UserPromptSubmit", "PreToolUse")


class SettingsError(Exception):
    """The settings file cannot be changed safely."""


def vaaf_hooks(enforce: bool, port: int = DEFAULT_PORT) -> dict:
    hooks = {}
    for event in ENFORCE_EVENTS if enforce else LOG_EVENTS:
        handler = {
            "type": "http",
            "url": f"http://127.0.0.1:{port}{HOOK_PATH}",
            "timeout": 5,
            "headers": {"Authorization": f"Bearer ${TOKEN_VARIABLE}"},
            "allowedEnvVars": [TOKEN_VARIABLE],
        }
        if enforce and event in BLOCK_ON_FAILURE:
            handler["onFailure"] = "block"
        hooks[event] = [{"hooks": [handler]}]
    return hooks


def _is_vaaf_handler(handler) -> bool:
    return (
        isinstance(handler, dict)
        and handler.get("type") == "http"
        and str(handler.get("url", "")).endswith(HOOK_PATH)
        and TOKEN_VARIABLE in json.dumps(handler.get("headers"))
    )


def merge_settings(settings: dict, enforce: bool, port: int = DEFAULT_PORT) -> dict:
    """A copy of the settings with VAAF's hooks added, replacing any it added before."""
    if not isinstance(settings, dict):
        raise SettingsError("it does not contain a JSON object")
    merged = deepcopy(settings)
    hooks = merged.setdefault("hooks", {})
    if not isinstance(hooks, dict) or not all(isinstance(groups, list) for groups in hooks.values()):
        raise SettingsError('its "hooks" do not have the expected form')

    for event, groups in list(hooks.items()):
        kept = []
        for group in groups:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            if isinstance(handlers, list) and any(map(_is_vaaf_handler, handlers)):
                others = [h for h in handlers if not _is_vaaf_handler(h)]
                if not others:
                    continue
                group = {**group, "hooks": others}
            kept.append(group)
        if kept or not groups:
            hooks[event] = kept
        else:
            del hooks[event]

    for event, groups in vaaf_hooks(enforce, port).items():
        hooks.setdefault(event, []).extend(groups)
    return merged


def install(project: Path, enforce: bool, port: int = DEFAULT_PORT) -> tuple[Path, Path | None, bool]:
    """Write the hooks to the project's .claude/settings.json.

    Returns the file, the backup of the previous version (if there was one to
    keep), and whether anything changed. Raises SettingsError, without writing
    anything, if the existing file cannot be read."""
    if not project.is_dir():
        raise SettingsError(f"{project} is not a folder")
    # Follow links, so that a linked settings file stays a link.
    path = (project / ".claude" / "settings.json").resolve()
    before, settings = None, {}
    if path.exists():
        try:
            before = path.read_bytes()
            settings = json.loads(before.decode("utf-8-sig"))
        except (OSError, ValueError) as error:
            raise SettingsError(f"{path} was not changed, because it could not be read: {error}") from None
    try:
        merged = merge_settings(settings, enforce, port)
    except SettingsError as error:
        raise SettingsError(f"{path} was not changed, because {error}") from None
    if before is not None and merged == settings:
        return path, None, False

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        backup = _back_up(path, before) if before is not None else None
        # Write next to the file and swap, so a crash cannot leave half a file.
        temporary = path.with_name(f"{path.name}.vaaf-{os.getpid()}.tmp")
        temporary.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    except OSError as error:
        raise SettingsError(f"{path} could not be written: {error}") from None
    return path, backup, True


def _back_up(path: Path, content: bytes) -> Path:
    """Save the content under a new name. Never overwrites an earlier backup."""
    number = 1
    while True:
        backup = path.with_name(f"{path.name}.backup-{number}")
        try:
            with open(backup, "xb") as file:
                file.write(content)
            return backup
        except FileExistsError:
            number += 1
