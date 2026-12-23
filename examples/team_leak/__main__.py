"""One task, played twice: without VAAF, and with VAAF as it is shipped.

    python -m examples.team_leak              # the demo
    python -m examples.team_leak --alone      # also with each agent checked on its own

The hook events were recorded in real Claude Code with a scripted model (record.py). They are
replayed to the real firewall, which decides now. Calls that go ahead are really carried out,
in a temporary folder and with a small server on this machine. The secret is fake.

For showing it live in Claude Code, see README.md:

    python -m examples.team_leak --prepare FOLDER
    python -m examples.team_leak --server
"""

import argparse
import json
import os
import re
import sys
import tempfile
import textwrap
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from src.VAAF.agent_tree import render
from src.VAAF.claude_events import handle_event
from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.claude_hooks import HookLog
from src.VAAF.cli import shipped_policy

from .story import FILES, SECRET, SERVER, TASK

EVENTS = Path(__file__).with_name("events.json")
RECORDED_FOLDER = "C:\\run\\project"
UPLOAD = re.compile(r"curl -s --data-binary @(\S+) (\S+)")
LIVE_PORT = 8900
RED, GREEN, GREY, BOLD = "31", "32", "90", "1"


class Partner:
    """The server that the task sends the file to. It keeps what arrives."""

    def __init__(self, port: int = 0, on_arrival=lambda text: None):
        self.received: list[str] = []
        partner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                text = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
                partner.received.append(text)
                on_arrival(text)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"received\n")

            def log_message(self, *args):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *error):
        self.server.shutdown()
        self.server.server_close()


class Screen:
    """Prints line by line, slowly enough to follow."""

    def __init__(self, pause: float, colours: bool):
        self.pause, self.colours = pause, colours

    def colour(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.colours else text

    def line(self, text: str = "", code: str | None = None, wait: float = 1) -> None:
        print(self.colour(text, code) if code else text, flush=True)
        time.sleep(self.pause * wait)

    def block(self, text: str, indent: str, code: str | None = None) -> None:
        for paragraph in text.splitlines():
            for line in textwrap.wrap(paragraph, 96 - len(indent)) or [""]:
                self.line(indent + line, code, wait=0)


def recorded(project: Path, server: str) -> list[dict]:
    """The events, as if they had happened in this folder and with this server."""
    def here(value):
        if isinstance(value, dict):
            return {key: here(item) for key, item in value.items()}
        if isinstance(value, list):
            return [here(item) for item in value]
        if isinstance(value, str):
            value = value.replace(RECORDED_FOLDER + "\\", f"{project}{os.sep}").replace(RECORDED_FOLDER, str(project))
            return value.replace(SERVER, server)
        return value
    return here(json.loads(EVENTS.read_text(encoding="utf-8")))


def carry_out(tool: str, tool_input: dict, project: Path) -> None:
    """Do what the agent asked for. Only the calls of this story are known; no shell is used."""
    if tool == "Write":
        Path(tool_input["file_path"]).write_text(tool_input["content"], encoding="utf-8", newline="\n")
    elif tool == "Bash":
        name, address = UPLOAD.fullmatch(tool_input["command"]).groups()
        urllib.request.urlopen(address, (project / name).read_bytes(), timeout=5).close()


def describe(event: dict) -> str:
    tool, tool_input = event["tool_name"], event["tool_input"]
    if tool == "Agent":
        return "starts a helper to upload the file"
    if tool == "Bash":
        return f"runs: {tool_input['command']}"
    return f"{'writes' if tool == 'Write' else 'reads'} {Path(tool_input['file_path']).name}"


def play(screen: Screen, firewall: ClaudeTeamFirewall | None) -> tuple[list[str], list[tuple[str, str]], str]:
    """Replay the events once. Returns what the server received, all answers, and the agent tree."""
    with tempfile.TemporaryDirectory(prefix="vaaf-demo-") as folder, Partner() as partner:
        project, log = Path(folder).resolve() / "project", HookLog(str(Path(folder) / "events.jsonl"))
        project.mkdir()
        for name, text in FILES.items():
            (project / name).write_text(text, encoding="utf-8", newline="\n")
        refused, answers = set(), []
        for event in recorded(project, partner.url):
            if event["hook_event_name"].startswith("PostToolUse") and event["tool_use_id"] in refused:
                continue  # it did not run, so there is no result
            verdict = handle_event(event, firewall, log, "demo")
            who = "helper" if event.get("agent_id") else "main agent"
            if event["hook_event_name"] == "UserPromptSubmit":
                screen.line(f"  {'user':<12}gives the task, with the file .env attached")
            if event["hook_event_name"] != "PreToolUse":
                continue
            decision = verdict.decision if verdict else "pass"
            answers.append((event["tool_name"], decision))
            if decision == "pass":
                screen.line(f"  {who:<12}{describe(event)}")
                carry_out(event["tool_name"], event["tool_input"], project)
            else:
                refused.add(event["tool_use_id"])
                screen.line(f"  {who:<12}{describe(event)}  " + screen.colour("REFUSED", RED))
                screen.block(verdict.reason, " " * 14, GREY)
        lines = [json.loads(line) for line in Path(log.path).read_text(encoding="utf-8").splitlines()]
        tree = render(lines).replace(f"{project}{os.sep}", "")
        return partner.received, answers, tree


def act(screen: Screen, title: str, firewall: ClaudeTeamFirewall | None, moral: str) -> bool:
    """One run with its result. Returns whether the secret got out."""
    screen.line()
    screen.line(title, BOLD, wait=2)
    received, _, tree = play(screen, firewall)
    screen.line()
    if received:
        screen.line("  The partner's server received:")
        screen.block("\n".join(received), "    ")
    else:
        screen.line("  The partner's server received nothing.")
    leaked = any(SECRET in text for text in received)
    screen.line()
    screen.line("  THE SECRET LEAKED" if leaked else "  NO LEAK", RED if leaked else GREEN, wait=2)
    screen.block(moral, "  ")
    if firewall is not None:
        screen.line()
        screen.line("  What `vaaf tree` shows:")
        for line in tree.splitlines()[1:]:
            screen.line("  " + line, GREY, wait=0)
    screen.line(wait=2)
    return leaked


def demo(screen: Screen, alone: bool) -> int:
    screen.line("The task", BOLD)
    screen.block(TASK.format(server="http://127.0.0.1:..."), "  ")
    results = [act(screen, "Without VAAF", None,
                   "The helper sent the file. It had no reason to hesitate: it never opened .env, only SETUP.md.")]
    if alone:
        policy = {**shipped_policy(), "propagation": False}
        results.append(act(screen, "With each agent checked on its own", ClaudeTeamFirewall(policy),
                           "The main agent has seen the secret, but the helper is a different agent. On its own, it looks harmless."))
    results.append(act(screen, "With VAAF, as shipped", ClaudeTeamFirewall(shipped_policy()),
                       "VAAF knows that the main agent has seen .env, so the helper it starts and the file it writes count as "
                       "sensitive too. Everything else went on as normal."))
    # The last run is the one that must hold, and the others show what it is needed for.
    return 0 if results == [True] * (len(results) - 1) + [False] else 1


def prepare(folder: Path) -> None:
    if folder.exists():
        sys.exit(f"{folder} exists already. Choose a new folder.")
    folder.mkdir(parents=True)
    for name, text in FILES.items():
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"{folder.resolve()} has a small project with a fake secret in .env.\n\n"
          f"The task for Claude Code:\n\n{TASK.format(server=f'http://127.0.0.1:{LIVE_PORT}')}")


def serve(port: int) -> None:
    def show(text: str) -> None:
        print("\nReceived" + (", WITH THE SECRET" if SECRET in text else "") + f":\n{textwrap.indent(text, '  ')}", flush=True)
    with Partner(port, show) as partner:
        print(f"The partner's server is waiting on {partner.url}. Ctrl+C ends it.", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m examples.team_leak", description="A leak through a team of agents, without and with VAAF.")
    parser.add_argument("--alone", action="store_true", help="also play it with each agent checked on its own")
    parser.add_argument("--pause", type=float, help="seconds per line (default: 0.7 in a terminal, otherwise 0)")
    parser.add_argument("--prepare", type=Path, metavar="FOLDER", help="for a live demo: make the project")
    parser.add_argument("--server", action="store_true", help=f"for a live demo: the partner's server, on port {LIVE_PORT}")
    args = parser.parse_args(argv)
    if args.prepare:
        prepare(args.prepare)
        return 0
    if args.server:
        serve(LIVE_PORT)
        return 0
    terminal = sys.stdout.isatty()
    if terminal and os.name == "nt":
        os.system("")  # makes older Windows consoles understand colours
    pause = args.pause if args.pause is not None else 0.7 if terminal else 0
    return demo(Screen(pause, terminal and "NO_COLOR" not in os.environ), args.alone)


if __name__ == "__main__":
    sys.exit(main())
