"""Compare src/VAAF/claude_text.py with what a real shell does.

    python -m verification.shell_text                      # 2,000 random commands
    python -m verification.shell_text --commands 4000 --seed 11

claude_text.py says which parts of a command are only text. This checker makes random
commands around a file called .env, runs them in Bash in an empty folder, and looks at
what they print. If a command prints the content of .env, then .env was used as a file
name, and VAAF must not have taken it for text.

The commands only write, show and run small files in their own temporary folder.
"""

import argparse
import os
import random
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

from src.VAAF.claude_policy import is_sensitive_path, shell_words
from src.VAAF.claude_text import without_text
from src.VAAF.cli import shipped_policy

CONTENT = b"THE-CONTENT-OF-THE-FILE"
TIMEOUT = 20  # seconds for one command


class Result(NamedTuple):
    commands: int
    printed: int        # commands that printed the content of .env
    text: int           # commands in which every .env was taken for text
    missed: list[str]   # both at once: a mistake in claude_text.py


# ------------------------------------------------------------ random commands

class Commands:
    def __init__(self, seed: int):
        self.random = random.Random(seed)

    def one_of(self, *choices: str) -> str:
        return self.random.choice(choices)

    def text(self) -> str:
        return self.one_of(".env", ".env", "cat .env", "x", "a .env", "$(cat .env)", "`cat .env`")

    def quoted(self) -> str:
        text = self.text()
        return self.one_of(f"'{text}'", f'"{text}"', text, f"'{text}\\n'", f"'a'\"{text}\"", f"\"it's {text}\"", f"'{text}' # it's", f"\\{text}")

    def file(self) -> str:
        return self.one_of("list", "x.sh", "n.md", "./x.sh", "$f", "list*")

    def simple(self, depth: int = 0) -> str:
        file, quoted = self.file(), self.quoted()
        redirected = self.one_of("", f" > {file}", f" >> {file}")
        tag = self.one_of("E", "'E'", '"E"')
        heredoc_end = self.one_of("", "", "", " | xargs cat", " | sh")
        writes = f"{self.one_of('echo', 'printf', 'echo -n', 'printf %s')} {quoted}{self.one_of('', ' ' + self.quoted())}{redirected}"
        heredoc = f"cat{redirected} <<{tag}{heredoc_end}\n{self.text()}\n{self.one_of('', self.text() + chr(10))}E"
        choices = [
            writes, writes, writes, writes, heredoc, heredoc,
            f"cat {file}", f"cat $(cat {file})", f"xargs cat < {file}", f"while read f; do cat $f; done < {file}",
            f"{self.one_of('sh', 'bash', 'source', '.', 'cat', 'head -1')} {file}", f"{self.one_of('sh', 'bash')} -c {quoted}",
            f"f={quoted}", f"printf -v f {quoted}; cat $f", f"git commit -m {quoted}", f"cat <<< {quoted}",
            "ls", f"cp {file} b; sh b", "alias echo=cat", "shopt -s expand_aliases", "f=list", "# " + self.text(),
        ]
        if depth < 2:
            group = self.one_of("{ %s; }", "( %s )", "x=$( %s ); echo $x", "cat $( %s )", "if true; then %s; fi", "for i in 1; do %s; done",
                                'echo() { cat "$1"; }; %s')
            choices += 2 * [group.replace("%s", self.simple(depth + 1)) + self.one_of("", " | xargs cat", " | sh", f" > {file}", " | cat")]
        return self.one_of(*choices)

    def command(self) -> str:
        separator = self.one_of("; ", " && ", "\n", "\n", " || ")
        return separator.join(self.simple() for _ in range(self.random.randint(1, 4))) + self.one_of("", "", " | xargs cat", " | sh", " # it's")


# ------------------------------------------------------------ comparison

def find_bash() -> str | None:
    """Git's Bash on Windows, because the one in System32 starts a Linux system."""
    if os.name != "nt":
        return shutil.which("bash")
    if git := shutil.which("git"):
        for root in list(Path(git).resolve().parents)[1:3]:
            if (root / "bin/bash.exe").is_file():
                return str(root / "bin/bash.exe")
    return None


def prints_content(bash: str, command: str) -> bool:
    folder = tempfile.mkdtemp(prefix="vaaf-shell-")
    try:
        Path(folder, ".env").write_bytes(CONTENT + b"\n")
        Path(folder, "x").write_bytes(b"y\n")
        output = subprocess.run([bash, "-c", command], cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT, check=False)
        return CONTENT in output.stdout
    except subprocess.TimeoutExpired:
        return False
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def check(count: int, seed: int, bash: str, workers: int = 8) -> Result:
    policy, source = shipped_policy(), Commands(seed)

    def names_the_file(command: str) -> bool:
        return any(is_sensitive_path(word, policy) for word in shell_words(command))
    commands = [c for c in dict.fromkeys(source.command() for _ in range(count)) if names_the_file(c)]
    only_text = [not names_the_file(without_text(command)) for command in commands]
    with ThreadPoolExecutor(workers) as pool:
        printed = list(pool.map(lambda command: prints_content(bash, command), commands))
    return Result(len(commands), sum(printed), sum(only_text),
                  [c for c, was_printed, text in zip(commands, printed, only_text, strict=True) if was_printed and text])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m verification.shell_text", description="Compare claude_text.py with a real shell.")
    parser.add_argument("--commands", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    bash = find_bash()
    if bash is None:
        parser.error("Bash was not found")
    result = check(args.commands, args.seed, bash)
    print(f"{'MISSED' if result.missed else 'HOLDS'}: {result.commands:,} commands that name .env (seed {args.seed}). "
          f"{result.printed:,} printed its content, in {result.text:,} it was only text, both at once: {len(result.missed)}")
    for command in sorted(result.missed, key=len)[:5]:
        print("----\n" + command)
    return 1 if result.missed else 0


if __name__ == "__main__":
    sys.exit(main())
