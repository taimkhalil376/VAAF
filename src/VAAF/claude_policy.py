"""Pure policy checks for Claude Code tools.

No state, no I/O, no clock: the same tool call, labels and policy always give
the same answer. The stateful part (which agent holds which labels) lives in
claude_firewall.py.
"""

import posixpath
import re
import shlex
from fnmatch import fnmatchcase

from .claude_text import without_text

POLICY_LIST_KEYS = (
    "sensitive_paths",
    "egress_tools",
    "local_tools",
    "bash_allowed_when_sensitive",
    "mcp_allowed_when_sensitive",
)
DECISIONS = ("deny", "ask")
# Optional, so that older policy files keep working and keep their meaning.
OPTIONAL_LIST_KEYS = (
    # Not for code_files. A pattern without / is about the file's own name only, so that a
    # project in a folder called secret-santa is not a secret as a whole.
    "sensitive_names",
    "code_files",       # source code and docs: src/secrets_manager.py is about secrets, it holds none
    "never_sensitive",  # file names that are safe wherever they are, such as .env.example
)
# What happens when an agent asks to open a sensitive file:
#   deny   refuse; the agent never sees the secret, so it can go on working
#   ask    let a person decide; the agent becomes sensitive if the read goes ahead
#   track  allow, and treat the agent as sensitive from then on
SENSITIVE_READS = ("deny", "ask", "track")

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
# Added to a command's tool_input before the decision (claude_files.py): files that it
# means by a wildcard or a folder, and folders with too many files to look through.
EXPANDED_FILES = "vaaf_expanded_files"
UNCHECKED_FOLDERS = "vaaf_unchecked_folders"
# Words that look like secret files by their name, but there is no such file: "credentials"
# in a sentence, or client_credentials in `python -c "import client_credentials"`.
NOT_FILES = "vaaf_not_files"
# Added to the hook event itself by claude_forks.py
COPIED_FROM = "vaaf_copied_from"

# A command containing any of these could chain, redirect or substitute,
# so it is never treated as one of the allowed commands.
SHELL_METACHARACTERS = set(";&|<>$`(){}\n\r\\")


def validate_claude_policy(policy: dict) -> bool:
    if not isinstance(policy, dict):
        return False
    required = set(POLICY_LIST_KEYS) | {"decision"}
    if not required <= set(policy) <= required | set(OPTIONAL_LIST_KEYS) | {"sensitive_read", "propagation"}:
        return False
    if not isinstance(policy.get("propagation", True), bool):
        return False
    if policy.get("sensitive_read", "track") not in SENSITIVE_READS:
        return False
    for key in (*POLICY_LIST_KEYS, *OPTIONAL_LIST_KEYS):
        values = policy.get(key, [])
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


def is_sensitive_path(path: str, policy: dict, names: bool = True) -> bool:
    """Match a path, and its file name, against the sensitive patterns.
    Case-insensitive, so it errs towards matching. Without `names`, only the patterns
    of sensitive_paths count, not the vaguer ones of sensitive_names."""
    if not isinstance(path, str) or not path.strip():
        return False
    full = normalize_path(path)
    name = posixpath.basename(full)
    if not full.startswith("/") and not _WINDOWS_DRIVE.match(full):
        full = "/" + full  # so that */secrets/* also matches secrets/key.txt

    def matches(key: str, *candidates: str) -> bool:
        return any(fnmatchcase(c, pattern.lower()) for pattern in policy.get(key, []) for c in candidates)

    if matches("never_sensitive", name):
        return False
    if matches("sensitive_paths", name, full):
        return True
    if not names:
        return False
    by_name = any(fnmatchcase(full if "/" in pattern else name, pattern.lower())
                  for pattern in policy.get("sensitive_names", []))
    return by_name and not matches("code_files", name)


def paths_in(tool: str, tool_input: dict, fields: dict) -> list[str]:
    return [
        tool_input[key]
        for key in fields.get(tool, ())
        if isinstance(tool_input.get(key), str) and tool_input[key].strip()
    ]


def read_paths(tool: str, tool_input: dict) -> list[str]:
    """Paths whose contents this call shows to the agent."""
    if tool in COMMAND_TOOLS:
        not_files = set(texts(tool_input.get(NOT_FILES)))
        words = file_words(tool_input.get("command"), powershell=tool == "PowerShell")
        return [word for word in words if word not in not_files] + texts(tool_input.get(EXPANDED_FILES))
    return paths_in(tool, tool_input, READ_PATH_FIELDS)


def texts(value) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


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
        words.extend(re.split(r"\\[nrt0]", piece))  # printf '.env\n'
        if piece.startswith("-"):
            words.append(piece[2:])
        words.append(piece.rstrip("*?"))
    return [word for word in dict.fromkeys(words) if word]


# Anything that could make the shell see different words than shlex does. A command
# containing one of these is scanned in full.
_HARD_TO_PARSE = set("$`\\\n\r(){}\u2018\u2019\u201c\u201d")
# `--exclude=.env` names a file that is not used. Only plain values, so that nothing hides there.
_LEFT_OUT = re.compile(r"(?<!\S)--exclude(?:-dir)?=[\w./*-]+(?=\s|$)")
_DISCARDED_ERRORS = re.compile(r"\s2>(?:/dev/null|&1)(?=\s|$)")
_NAMES_ONLY = ("ls", "mkdir", "touch")            # show or create names, never contents
_FILTERS = ("grep", "head", "tail", "wc", "sort", "uniq")
_COMMIT_FLAGS = {"-a", "--all", "--amend", "--no-edit", "--allow-empty", "-q", "--quiet"}
_COMMIT_MESSAGE = {"-m", "-am", "--message"}
_SEARCH_FLAGS = re.compile(r"-[rRnilwcoEFsvx]+|--(?:include|exclude|exclude-dir|color)=.*")


def file_words(command, powershell: bool = False) -> list[str]:
    """The words of a command that could be files whose contents it uses. Leaves out
    words that clearly are not: a commit message, a search pattern, names given to `ls`,
    text that is written or sent. When in doubt, every word counts."""
    if not isinstance(command, str):
        return []
    command = without_text(command, powershell)
    command = _LEFT_OUT.sub("", command)
    segments = _split_command(command)
    if segments is None:
        return shell_words(command)
    return shell_words(" ".join(word for segment in segments for word in segment))


def _split_command(command: str) -> list[list[str]] | None:
    """The command's parts without their harmless words, or None if it is not simple."""
    if any(ch in _HARD_TO_PARSE for ch in command):
        return None
    lexer = shlex.shlex(_DISCARDED_ERRORS.sub(" ", command), posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        return None
    pipelines = [[[]]]
    for token in tokens:
        if token in (";", "&&", "||"):
            pipelines.append([[]])
        elif token == "|":
            pipelines[-1].append([])
        elif token and set(token) <= set(";&|<>"):
            return None  # a redirection or a background job
        else:
            pipelines[-1][-1].append(token)
    result = []
    for pipeline in pipelines:
        # `ls .env | xargs cat` opens the file, so output may only go into plain filters.
        contained = all(part and part[0] in _FILTERS for part in pipeline[1:])
        result += [_without_harmless_words(part) if contained else part for part in pipeline]
    return result


def _without_harmless_words(words: list[str]) -> list[str]:
    if words[:1] and words[0] in _NAMES_ONLY or words == ["gh", "secret", "list"]:
        return []
    start = 1  # git may have options of its own before the command: git -c name=value commit
    while words[:1] == ["git"] and words[start:start + 1] and words[start] in ("-c", "-C"):
        start += 2
    if words[:1] == ["git"] and words[start:start + 1] == ["commit"]:
        kept, rest = words[1:start], iter(words[start + 1:])
        for word in rest:
            if word in _COMMIT_MESSAGE:
                next(rest, None)
            elif word.startswith("-") and word not in _COMMIT_FLAGS and not word.startswith("--message="):
                return words  # such as -F, which reads a file
            elif not word.startswith("-"):
                kept.append(word)
        return kept
    if words[:1] and words[0] in ("grep", "rg"):
        flags = [w for w in words[1:] if w.startswith("-")]
        if all(_SEARCH_FLAGS.fullmatch(flag) for flag in flags):
            others = [w for w in words[1:] if not w.startswith("-")]
            return flags + others[1:]  # the first one is the pattern
    return words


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
_RESULT_LINES = (re.compile(_RESULT_PATH + ":"), re.compile(_RESULT_PATH + r"-\d+-"))
# With context lines but without line numbers, a line is `path-text`.
_CONTEXT_OPTION = re.compile(r"\s-(?:[A-Za-z]*[ABC]\s*\d*|\d+)(?=\s|$)|--(?:after-|before-)?context|\s-Context\b", re.IGNORECASE)
_LONGEST_NAME = 300


def searches(tool: str, tool_input: dict) -> bool:
    """Could the result show lines of files that the input does not name?"""
    if tool in COMMAND_TOOLS:
        return _SEARCH_COMMAND.search(str(tool_input.get("command"))) is not None
    return tool == "Grep"


def _shows_context(tool: str, tool_input: dict) -> bool:
    if tool == "Grep":
        return any(tool_input.get(key) for key in ("-A", "-B", "-C", "context"))
    return _CONTEXT_OPTION.search(str(tool_input.get("command"))) is not None


def _line_paths(line: str, context: bool) -> list[str]:
    """What could be the name of the file that this line of a search result is from."""
    paths = [match[1] for pattern in _RESULT_LINES if (match := pattern.match(line))]
    if context:
        start = line[:_LONGEST_NAME]
        paths += [start[:i] for i, ch in enumerate(start) if ch == "-" and i and not re.search(r"[\s:()]", start[:i])]
    return paths


def _result_field(tool: str, tool_input: dict) -> str | None:
    """Where the result of a search is in the tool's response. None if it is not a search."""
    if tool == "Grep":
        return "content"
    if tool in SHELL_TOOLS and searches(tool, tool_input):
        return "stdout"
    return None


def search_result_paths(tool: str, tool_input: dict, response) -> list[str]:
    """Files whose lines appear in the output of Grep or a shell search. A search
    over a folder does not name them in its input. The response of a failed call is
    its error text, which contains the output too."""
    field = _result_field(tool, tool_input)
    output = response.get(field) if isinstance(response, dict) and field else response
    if field is None or not isinstance(output, str):
        return []
    context = _shows_context(tool, tool_input)
    return list(dict.fromkeys(path for line in output.splitlines() for path in _line_paths(line, context)))


def saved_output_paths(response) -> list[str]:
    """Files in which Claude Code saved the output of a command: all of it if it was long
    (persistedOutputPath), or what a background command prints (backgroundOutputPath)."""
    if not isinstance(response, dict):
        return []
    return [value for key, value in response.items() if key.endswith("OutputPath") and isinstance(value, str) and value]


def without_secret_lines(tool: str, tool_input: dict, response, policy: dict) -> tuple[dict, dict[str, int]] | None:
    """The response of a search without the lines from sensitive files, and how many
    were left out per file. None if there are none. The full output may also have been
    saved to a file: see saved_output_paths."""
    field = _result_field(tool, tool_input)
    if field is None or not isinstance(response, dict) or not isinstance(response.get(field), str):
        return None
    context = _shows_context(tool, tool_input)
    secret = {path for path in search_result_paths(tool, tool_input, response) if is_sensitive_path(path, policy)}
    kept, left_out = [], {}
    for line in response[field].split("\n"):
        source = next((p for p in _line_paths(line, context) if p in secret), None)
        if source is None:
            kept.append(line)
        else:
            left_out[source] = left_out.get(source, 0) + 1
    if not left_out:
        return None
    changed = {**response, field: "\n".join(kept)}
    if isinstance(response.get("numLines"), int):
        changed["numLines"] = max(0, response["numLines"] - sum(left_out.values()))
    return changed, left_out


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
