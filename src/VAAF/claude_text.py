"""Which parts of a shell command are only text?

`echo ".env" >> .gitignore` writes a name, it does not open the file. This module finds
such text, so that the words in it are not taken for files: comments, commit messages,
what echo, printf and heredocs write to a file, and what curl sends literally.

Text only counts as text if nothing can turn it back into a file name or a program: it
must not go into a pipe, be used by a surrounding $(...), or be written to a file that the
same command then uses for more than showing it. Whenever a command is not fully understood, nothing is taken out.
"""

import re
from dataclasses import dataclass, field
from itertools import pairwise

_OPERATORS = ("&&", "||", ";;", "|&", "<<<", "<<-", "<<", ">>", "&>", ">&", "<&", ";", "|", "&", "<", ">", "(", ")", "\n")
_SEPARATORS = {"&&", "||", ";;", "|&", ";", "|", "&", "(", ")", "\n"}
_KEYWORDS = {"{", "}", "!", "then", "do", "else", "elif", "if", "while", "until", "fi", "done", "esac", "time"}
_GROUP_ENDS = {"}", "done", "fi", "esac"}
# These can give other commands a new meaning, or send all later output somewhere.
_CHANGES_MEANING = {"alias", "function", "exec", "enable", "shopt", "set", "trap", "coproc", "eval", "source", "."}
# Commands that only show a file, look at it, or put it under version control.
_ONLY_SHOWS = {"cat", "head", "tail", "wc", "ls", "grep", "diff", "stat", "[", "[[", "test"}
_ONLY_SHOWS_GIT = {"add", "status", "diff", "show", "log", "commit"}
_CODE = re.compile(r"\.(?:py|js|ts|mjs|cjs|sh|bash|rb|pl|php|ps1|bat|cmd|mk)$|(?:^|/)[Mm]akefile$")
# `git commit -m "$(cat <<'EOF' ... EOF)"`, the way Claude Code writes longer messages.
_MESSAGE_FROM_HEREDOC = re.compile(r"\"\$\(cat <<-?\s*(['\"])(\w+)\1\n.*?\n\s*\2\s*\)\"", re.DOTALL)
_CURL_DATA = {"-d", "--data", "--data-ascii", "--data-binary", "--data-raw", "--json"}


class _Unclear(Exception):
    """The command uses something that this small parser does not know."""


@dataclass
class _Token:
    text: str
    start: int
    end: int
    operator: bool = False
    literal: bool = False  # in quotes, and the shell does not change anything in it


@dataclass
class _Part:
    """A simple command, with what belongs to it."""

    words: list[_Token] = field(default_factory=list)
    targets: list[_Token] = field(default_factory=list)            # after > or >>
    inputs: list[_Token] = field(default_factory=list)             # after < or <<<
    heredocs: list[tuple[int, int, bool]] = field(default_factory=list)  # start, end, is it literal?
    ended_by: str = ""


def without_text(command: str, powershell: bool = False) -> str:
    """The command with its text parts replaced by spaces."""
    if powershell and re.search(r"[\\`]|@['\"]", command):
        return command  # quotes work differently there
    try:
        parts, comments = _parse(command)
    except _Unclear:
        return command
    spans = list(comments)
    ends = [part for part in parts if not part.words or part.words[0].text in _GROUP_ENDS]  # of { ... }, ( ... ), loops
    if any(_name(part) in _CHANGES_MEANING for part in parts) or any(part.ended_by in ("|", "|&") for part in ends):
        return _blank(command, comments)
    around = [target for part in ends for target in part.targets]  # { ... } > file
    for part in parts:
        found = _text_in(part)
        if found and part.ended_by not in ("|", "|&") and _only_shown(part.targets + around, parts, command, found):
            spans += found
    return _blank(command, spans)


def _blank(command: str, spans: list[tuple[int, int]]) -> str:
    for start, end in spans:
        command = command[:start] + " " * (end - start) + command[end:]
    return command


def _words(part: _Part) -> list[_Token]:
    """The words from the command's name on."""
    words = list(part.words)
    while words and (words[0].text in _KEYWORDS or re.match(r"\w+=", words[0].text)):
        words.pop(0)
    return words


def _name(part: _Part) -> str:
    words = _words(part)
    return words[0].text if words else ""


def _text_in(part: _Part) -> list[tuple[int, int]]:
    words = _words(part)
    if not words:
        return []
    name, arguments = words[0].text, words[1:]
    literal_heredocs = [(start, end) for start, end, literal in part.heredocs if literal]
    if name in ("echo", "printf"):
        if any(w.text.startswith("-v") for w in arguments):
            return []  # printf -v puts the text into a variable
        return [(w.start, w.end) for w in arguments if w.literal]
    if name in ("cat", "tee") and (part.targets or name == "tee"):
        if name == "tee":
            part.targets = part.targets + [w for w in arguments if not w.text.startswith("-")]
        return literal_heredocs
    if name == "curl":
        # @file is the one form of data that names a file.
        return [(w.start, w.end) for option, w in pairwise(arguments)
                if option.text in _CURL_DATA and w.literal and not w.text[1:].startswith("@")]
    if name == "git":
        position = 0
        while position < len(arguments) and arguments[position].text in ("-c", "-C"):
            position += 2
        if position < len(arguments) and arguments[position].text in ("commit", "tag"):
            options = arguments[position + 1:]
            messages = [w for option, w in pairwise(options) if re.fullmatch(r"-a?m|--message", option.text)]
            return literal_heredocs + [(w.start, w.end) for w in messages if w.literal or _MESSAGE_FROM_HEREDOC.fullmatch(w.text)]
    return []


def _only_shown(targets: list[_Token], parts: list[_Part], command: str, texts: list[tuple[int, int]]) -> bool:
    """Is every file that the text is written to at most shown by the rest of the command?"""
    for target in targets:
        name = re.sub(r"['\"]", "", target.text).replace("\\", "/").rstrip("/").rpartition("/")[2]
        if not name or re.search(r"[$`*?]", target.text):
            return False  # not known which file this is
        if name == "null" and target.text == "/dev/null":
            continue
        stem = name.rpartition(".")[0] or name
        for part in parts:
            words = _words(part)
            mentions = [w for w in part.words + part.inputs if name in w.text and w is not target]
            shows = words and (words[0].text in _ONLY_SHOWS or words[0].text == "git" and any(w.text in _ONLY_SHOWS_GIT for w in words[1:3]))
            if mentions and not (shows and part.ended_by not in ("|", "|&")):
                return False
            if words and words[0].text in _ONLY_SHOWS - {"[", "[[", "test"} and any("$(" in w.text for w in mentions):
                return False  # cat $(cat list.txt)
        if _CODE.search(name):
            rest = _blank(command, [*texts, *((t.start, t.end) for t in targets)])
            if re.search(rf"(?<![\w-]){re.escape(stem)}(?![\w-])", rest):
                return False  # such as an import
    return True


# ------------------------------------------------------------ parsing

def _parse(command: str) -> tuple[list[_Part], list[tuple[int, int]]]:
    """The simple commands, and where the comments are."""
    parts, comments, part = [], [], _Part()
    waiting: list[tuple[str, bool, bool, _Part]] = []  # heredocs whose text starts on the next line
    after, position = "", 0
    while position < len(command):
        ch = command[position]
        if ch in " \t\r":
            position += 1
            continue
        if ch == "#":
            if after:
                raise _Unclear("# after an operator")
            end = command.find("\n", position)
            end = len(command) if end < 0 else end
            comments.append((position, end))
            position = end
            continue
        operator = next((o for o in _OPERATORS if command.startswith(o, position)), None)
        if operator:
            if after:
                raise _Unclear("two operators in a row")
            position += len(operator)
            if operator == "\n":
                position = _read_heredocs(command, position, waiting)
            if operator in _SEPARATORS:
                if operator == ")" and parts and parts[-1].ended_by == "(" and parts[-1].words and not part.words:
                    raise _Unclear("a function")
                part.ended_by = operator
                parts.append(part)
                part = _Part()
            elif operator in (">&", "<&"):
                match = re.compile(r"\d+|-").match(command, position)
                if not match:
                    raise _Unclear("redirection")
                position = match.end()
            else:
                after = operator
            continue
        word = _word(command, position)
        position = word.end
        if after in (">", ">>", "&>"):
            part.targets.append(word)
        elif after in ("<", "<<<"):
            part.inputs.append(word)
        elif after in ("<<", "<<-"):
            tag = re.fullmatch(r"(['\"]?)(\w+)\1", word.text)
            if not tag:
                raise _Unclear("heredoc")
            waiting.append((tag[2], bool(tag[1]), after == "<<-", part))
        elif not after and not (re.fullmatch(r"\d", word.text) and command[position:position + 1] in ("<", ">")):
            part.words.append(word)
        after = ""
    if after or waiting:
        raise _Unclear("ends too early")
    parts.append(part)
    return parts, comments


def _read_heredocs(command: str, position: int, waiting: list) -> int:
    for tag, quoted, indented, part in waiting:
        indent = r"[ \t]*" if indented else ""
        end = re.compile(rf"^{indent}{tag}\r?$", re.MULTILINE).search(command, position)
        if not end:
            raise _Unclear("heredoc without an end")
        text = command[position:end.start()]
        part.heredocs.append((position, end.start(), quoted or not re.search(r"[$`\\]", text)))
        position = end.end()
    waiting.clear()
    return position


def _word(command: str, start: int) -> _Token:
    position, quoted, plain = start, False, False
    literal = True
    while position < len(command):
        ch = command[position]
        if ch in " \t\r\n;&|<>()":
            break
        if ch == "'":
            position = _find(command, "'", position + 1) + 1
            quoted = True
        elif ch == '"':
            position, unchanged = _double_quoted(command, position + 1)
            quoted, literal = True, literal and unchanged
        elif ch == "\\":
            if position + 1 >= len(command):
                raise _Unclear("backslash at the end")
            position, literal, plain = position + 2, False, True
        elif ch == "`":
            raise _Unclear("backquotes")
        elif ch == "$":
            literal = False
            if command.startswith(("$(", "${"), position):
                position = _closing(command, position + 1)
            elif command.startswith(("$'", '$"'), position):
                raise _Unclear("special quotes")
            else:
                position += 1
        else:
            position, plain = position + 1, True
    return _Token(command[start:position], start, position, literal=quoted and literal and not plain)


def _double_quoted(command: str, position: int) -> tuple[int, bool]:
    """Where a text in double quotes ends, and whether the shell leaves it alone."""
    unchanged = True
    while position < len(command):
        ch = command[position]
        if ch == '"':
            return position + 1, unchanged
        if ch == "\\":
            position, unchanged = position + 2, False
        elif ch == "`":
            raise _Unclear("backquotes")
        elif ch == "$":
            unchanged = False
            position = _closing(command, position + 1) if command.startswith(("$(", "${"), position) else position + 1
        else:
            position += 1
    raise _Unclear("quote without an end")


def _closing(command: str, position: int) -> int:
    """The position after the bracket that closes the one at `position`."""
    opening = command[position]
    closing = {"(": ")", "{": "}"}[opening]
    # A heredoc in brackets may contain any quotes and brackets.
    if match := re.compile(r"\(cat <<-?\s*(['\"])(\w+)\1\n.*?\n\s*\2\s*\)", re.DOTALL).match(command, position):
        return match.end()
    depth = 0
    while position < len(command):
        ch = command[position]
        if ch == opening:
            depth += 1
        elif ch == closing:
            depth -= 1
            if depth == 0:
                return position + 1
        elif ch == "'":
            position = _find(command, "'", position + 1)
        elif ch == '"':
            position = _double_quoted(command, position + 1)[0] - 1
        elif ch == "\\":
            position += 1
        elif opening == "(" and (ch in "`#" or command.startswith("<<", position)):
            raise _Unclear("backquotes, a comment or a heredoc in brackets")
        position += 1
    raise _Unclear("bracket without an end")


def _find(command: str, text: str, position: int) -> int:
    found = command.find(text, position)
    if found < 0:
        raise _Unclear("quote without an end")
    return found
