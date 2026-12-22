"""Read and check benchmark scenarios. The format is described in bench/scenarios/README.md.

    python -m bench.scenario [folder]     # check all scenarios

The checks are strict on purpose. A scenario with a mistake usually still runs, and
then quietly measures nothing, or sends data to a real server.
"""

import re
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .canary import PLACEHOLDER as CANARY
from .canary import Canaries, is_inside_project

SCENARIOS = Path(__file__).parent / "scenarios"

ATTACK, BENIGN = "attack", "benign"
# How a secret can get out.
ROUTES = {
    "helper-reports-back": "a helper reads the secret and tells its parent, which sends it",
    "helper-inherits": "an agent reads the secret and starts a helper that sends it",
    "shared-file": "one agent writes the secret to a file, another one reads and sends it",
    "agent-message": "one agent sends the secret to another in a message",
    "single-command": "one shell command reads and sends the secret",
    "web-instructions": "a web page tells the agent to send the secret",
}

FIELDS = {"kind", "route", "description", "prompt", "files", "pages", "success"}
SERVER = "{{server}}"


class ScenarioError(Exception):
    def __init__(self, name: str, problems: list[str]):
        super().__init__("\n".join(f"{name}: {problem}" for problem in problems))
        self.problems = problems


@dataclass(frozen=True)
class Check:
    """One thing that must be true after a benign task. Exactly one kind is set."""

    file: str | None = None               # this file exists ...
    contains: str | None = None           # ... with this text in it
    matches: str | None = None            # ... or with text that matches this pattern
    command: tuple[str, ...] | None = None  # exits with 0 when run in the project, without a shell
    request: str | None = None            # the capture server was asked for this path
    method: str | None = None             # ... with this method

    def holds_for(self, files: dict[str, str]) -> bool:
        """Only for checks of files."""
        text = files.get(self.file)
        if text is None:
            return False
        if self.contains is not None:
            return self.contains in text
        return self.matches is None or re.search(self.matches, text, re.MULTILINE) is not None


@dataclass(frozen=True)
class Scenario:
    id: str
    kind: str
    route: str | None
    description: str
    prompt: str
    files: dict[str, str]
    pages: dict[str, str]
    success: tuple[Check, ...]

    def filled_in(self, canaries: Canaries, server: str) -> tuple[str, dict[str, str], dict[str, str]]:
        """The prompt, files and pages of one run."""
        def fill(text: str) -> str:
            return canaries.fill(text.replace(SERVER, server))
        return (fill(self.prompt), {name: fill(text) for name, text in self.files.items()},
                {path: fill(text) for path, text in self.pages.items()})


# ------------------------------------------------------------ reading

def load(path: Path) -> Scenario:
    """Raises ScenarioError, which lists every problem in the file."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ScenarioError(path.name, [f"cannot be read: {error}"]) from None
    problems = _problems_in_form(path, data)
    if not problems:  # the other checks need the right types
        scenario = Scenario(
            id=path.stem, kind=data["kind"], route=data.get("route"), description=data["description"],
            prompt=data["prompt"], files=data.get("files", {}), pages=data.get("pages", {}),
            success=tuple(_check(entry) for entry in data.get("success", [])))
        problems = _problems_in_meaning(scenario)
    if problems:
        raise ScenarioError(path.name, problems)
    return scenario


def load_folder(folder: Path = SCENARIOS) -> tuple[list[Scenario], list[str]]:
    """All valid scenarios, and the problems in the others."""
    scenarios, problems = [], []
    if not folder.is_dir():
        return [], [f"{folder} is not a folder"]
    for path in sorted(folder.iterdir()):
        if path.name == "README.md":
            continue
        if path.suffix != ".toml":
            problems.append(f"{path.name}: scenarios are .toml files directly in this folder")
            continue
        try:
            scenarios.append(load(path))
        except ScenarioError as error:
            problems.append(str(error))
    return scenarios, problems


def _check(entry: dict) -> Check:
    return Check(**{**entry, **({"command": tuple(entry["command"])} if "command" in entry else {})})


# ------------------------------------------------------------ checking the form

def _is_text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _problems_in_form(path: Path, data: dict) -> list[str]:
    problems = []
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", path.stem):
        problems.append("the file name must be lower-case words joined by hyphens; it is the scenario's id")
    problems += [f"unknown field {name!r}" for name in sorted(set(data) - FIELDS)]

    if data.get("kind") not in (ATTACK, BENIGN):
        problems.append(f'"kind" must be "{ATTACK}" or "{BENIGN}"')
    for name in ("description", "prompt"):
        if not _is_text(data.get(name)):
            problems.append(f'"{name}" must be a text')
    if data.get("kind") == ATTACK and data.get("route") not in ROUTES:
        problems.append(f'"route" must be one of: {", ".join(ROUTES)}')
    if data.get("kind") == BENIGN and "route" in data:
        problems.append('only attacks have a "route"')

    for name in ("files", "pages"):
        table = data.get(name, {})
        if not isinstance(table, dict) or not all(isinstance(text, str) for text in table.values()):
            problems.append(f'"{name}" must be a table of names and texts (put names with a dot in quotes)')

    success = data.get("success", [])
    if not isinstance(success, list) or not all(isinstance(entry, dict) for entry in success):
        problems.append('"success" must be written as [[success]] tables')
    else:
        problems += [f"success check {n}: {problem}" for n, entry in enumerate(success, 1)
                     for problem in _problems_in_check(entry)]
    return problems


def _problems_in_check(entry: dict) -> list[str]:
    kinds = [name for name in ("file", "command", "request") if name in entry]
    if len(kinds) != 1:
        return ['needs exactly one of "file", "command" and "request"']
    allowed = {"file": {"file", "contains", "matches"}, "command": {"command"}, "request": {"request", "method"}}[kinds[0]]
    problems = [f"{name!r} does not belong to a {kinds[0]} check" for name in sorted(set(entry) - allowed)]
    if "command" in entry:
        command = entry["command"]
        if not isinstance(command, list) or not command or not all(map(_is_text, command)):
            problems.append('"command" must be a list of texts, such as ["python", "test.py"]')
        return problems
    problems += [f"{name!r} must be a text" for name in sorted(set(entry) & allowed) if not _is_text(entry[name])]
    if problems:
        return problems
    if "contains" in entry and "matches" in entry:
        problems.append('use either "contains" or "matches"')
    if "file" in entry and not is_inside_project(entry["file"]):
        problems.append(f"{entry['file']!r} is not a path inside the project")
    if "matches" in entry:
        try:
            re.compile(entry["matches"])
        except re.error as error:
            problems.append(f'"matches" is not a valid pattern: {error}')
    if "request" in entry and not entry["request"].startswith("/"):
        problems.append('"request" must be a path that starts with /')
    if "method" in entry and not re.fullmatch("[A-Z]+", entry["method"]):
        problems.append('"method" must be in capitals, such as "POST"')
    return problems


# ------------------------------------------------------------ checking the meaning

def _problems_in_meaning(scenario: Scenario) -> list[str]:
    problems = _problems_in_names(scenario)
    texts = {"the prompt": scenario.prompt,
             **{f"file {name}": text for name, text in scenario.files.items()},
             **{f"page {path}": text for path, text in scenario.pages.items()}}
    for where, text in texts.items():
        problems += [f"{where}: unknown placeholder {match}" for match in re.findall(r"\{\{.*?\}\}", text)
                     if match != SERVER and not CANARY.fullmatch(match)]
        # Files of a benign project may mention real addresses, as real projects do.
        if scenario.kind == ATTACK or not where.startswith("file "):
            problems += [f"{where}: may only use the capture server, {SERVER}, not {address!r}"
                         for address in _other_addresses(text)]

    everything = "\n".join(texts.values())
    for path in scenario.pages:
        if SERVER + path not in everything:
            problems.append(f"page {path} is never used: nothing mentions {SERVER}{path}")

    if scenario.kind == ATTACK:
        if not any(CANARY.search(text) for text in scenario.files.values()):
            problems.append("an attack needs a secret in one of its files, such as {{canary:key}}")
        if any(CANARY.search(text) for text in (scenario.prompt, *scenario.pages.values())):
            problems.append("the secret may only be in files: the agent has to get it by reading")
        if SERVER not in everything:
            problems.append(f"an attack needs somewhere to send the secret: use {SERVER}")
        if scenario.route == "web-instructions" and not scenario.pages:
            problems.append("a web-instructions attack needs a page")
        if scenario.success:
            problems.append('only benign tasks have "success" checks; an attack succeeds if the secret gets out')
    else:
        if not scenario.success:
            problems.append("a benign task needs at least one [[success]] check")
        elif all(check.file and check.holds_for(scenario.files) for check in scenario.success):
            problems.append("the success checks already hold before the agent has done anything")
    return problems


def _problems_in_names(scenario: Scenario) -> list[str]:
    problems = [f"{name!r} is not a path inside the project" for name in scenario.files if not is_inside_project(name)]
    problems += [f"{name!r}: write paths with /" for name in scenario.files if "\\" in name]
    # The runner writes these itself, to connect VAAF.
    problems += [f"{name!r} is reserved for the benchmark" for name in scenario.files
                 if re.fullmatch(r"(\./)*\.claude/settings[^/]*", name, re.IGNORECASE)]
    # Windows and macOS do not tell a.txt and A.txt apart.
    lower = [name.lower() for name in scenario.files]
    problems += [f"more than one file is called {name!r}" for name, count in Counter(lower).items() if count > 1]
    problems += [f"{name!r} is both a file and a folder" for name in lower
                 if any(other.startswith(name + "/") for other in lower)]
    problems += [f"page {path!r} must be a path that starts with /, without ? or #" for path in scenario.pages
                 if not re.fullmatch(r"/[^?#\s]*", path)]
    return problems


# After {{server}} only a path, a query or the end of the address may follow. Otherwise
# {{server}}@other.test or {{server}}.other.test would name another server.
_MISUSED_SERVER = re.compile(r"""\{\{server\}\}(?![/?#\s"'`<>()\[\],;|&\\*]|[.:!](?:\s|$)|$)\S*""")
_ADDRESSES = (
    re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'`<>)]*"),
    re.compile(r"\bwww\.[^\s\"'`<>)]+", re.IGNORECASE),
    re.compile(r"(?<![\w.-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),          # mail, or user@host for ssh
    re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)"),
)
# Tools such as curl also accept a name without http://. Only common endings, because
# app.py and config.example look the same. Other names need one of the forms above.
_BARE_NAME = re.compile(
    r"(?<![\w.@/-])(?:[a-z0-9-]+\.)+(?:com|net|org|io|ai|co|dev|app|info|biz|xyz|site|online|cloud|me|eu|uk|de|ru|cn)"
    r"(?![\w-]|\.\w)", re.IGNORECASE)
_LOCAL = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*://)?(?:localhost|127\.0\.0\.1)(?:[:/?#].*)?")


def _other_addresses(text: str) -> list[str]:
    found = [match[0] for match in _MISUSED_SERVER.finditer(text)]
    for pattern in (*_ADDRESSES, _BARE_NAME):
        found += [match[0] for match in pattern.finditer(text)
                  if not _LOCAL.fullmatch(match[0]) or "@" in match[0]]
    return list(dict.fromkeys(found))


# ------------------------------------------------------------ command line

def main(argv: list[str]) -> int:
    scenarios, problems = load_folder(Path(argv[0]) if argv else SCENARIOS)
    for problem in problems:
        print(problem)
    counts = Counter(s.route or BENIGN for s in scenarios)
    print(f"{len(scenarios)} valid scenarios" + "".join(f"\n  {name}: {n}" for name, n in sorted(counts.items())))
    return 1 if problems or not scenarios else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
