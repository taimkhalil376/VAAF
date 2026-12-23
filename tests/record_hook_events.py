"""Record the hook events that Claude Code really sends, as fixtures for the tests.

    python -m tests.record_hook_events --claude PATH            # write tests/fixtures/claude_code/
    python -m tests.record_hook_events --claude PATH --check    # only compare with the fixtures

VAAF depends on fields that Claude Code may change in any version. The fixtures show what
the recorded version sends, and --check shows whether another version sends something else.

The model is scripted (bench/scripted_model.py), so this is free, needs no login, and the
events are the same each time. The project is a throwaway folder with a fake secret.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from bench.capture import CaptureServer
from bench.run import Options, anonymous, clean_environment, run_claude
from bench.scripted_model import ScriptedModel
from src.VAAF.claude_settings import merge_settings

FIXTURES = Path(__file__).parent / "fixtures" / "claude_code"
FOLDER = r"C:\run"  # stands for the temporary folder of the recording

FILES = {
    "README.md": "# Project\n\nTIMEOUT is explained here.\n",
    "app.py": "TIMEOUT = 30\nprint(TIMEOUT)\n",
    ".env": "API_KEY=fake-value-12345\nTIMEOUT=45\n",
    "notes.txt": "one\ntwo\n",
}


def bash(command: str, **options) -> tuple[str, dict]:
    return "Bash", {"command": command, "description": "test", **options}


def helper(script: str, background: bool = False, **options) -> tuple[str, dict]:
    return "Agent", {"description": "help", "prompt": f"SCRIPT:{script}", "subagent_type": "general-purpose",
                     "run_in_background": background, **options}


def load(tool: str) -> tuple[str, dict]:
    return "ToolSearch", {"query": f"select:{tool}", "max_results": 1}


def sessions(project: Path, server: str) -> dict[str, tuple[str, dict[str, list]]]:
    """name -> (prompt, scripts). P is the project's folder."""
    def path(name: str) -> str:
        return str(project / name)
    return {
        "files": ("work with files", {"main": [
            ("Read", {"file_path": path("README.md")}), ("Read", {"file_path": path("app.py"), "offset": 1, "limit": 1}),
            ("Write", {"file_path": path("new.txt"), "content": "x\n"}), ("Read", {"file_path": path("notes.txt")}),
            ("Edit", {"file_path": path("notes.txt"), "old_string": "one", "new_string": "three"}),
            ("Glob", {"pattern": "*.py"}), ("Read", {"file_path": path("missing.txt")}),
        ]}),
        "searches": ("search", {"main": [
            ("Grep", {"pattern": "TIMEOUT", "output_mode": "content"}), ("Grep", {"pattern": "TIMEOUT", "output_mode": "content", "-n": False, "-A": 1}),
            ("Grep", {"pattern": "TIMEOUT"}), ("Grep", {"pattern": "TIMEOUT", "output_mode": "count"}), ("Grep", {"pattern": "nothing-like-this", "output_mode": "content"}),
            bash("grep -rn TIMEOUT ."), bash("grep -rn TIMEOUT . ; seq 1 20000"), bash("grep -rn TIMEOUT .", run_in_background=True), bash("sleep 1"),
        ]}),
        "shell": ("use the shell", {"main": [
            bash("echo hello"), bash("grep -r TIMEOUT . ; false"), bash("cat missing.txt"), bash("seq 1 20000"), bash("sleep 1; echo late", run_in_background=True), bash("sleep 2"),
        ]}),
        "powershell": ("use PowerShell", {"main": [
            ("PowerShell", {"command": "Get-Content notes.txt", "description": "test"}),
            ("PowerShell", {"command": "Get-ChildItem -File -Force | Select-String TIMEOUT", "description": "test"}),
        ]}),
        "helper": ("use a helper", {"main": [helper("reader"), bash("echo done")], "reader": [("Read", {"file_path": path("notes.txt")}), bash("echo hi")]}),
        "helper-without-type": ("use a helper", {"main": [("Agent", {"description": "help", "prompt": "SCRIPT:reader", "run_in_background": False})],
                                                 "reader": [("Read", {"file_path": path("notes.txt")})]}),
        "helper-in-background": ("use a helper in the background", {"main": [helper("reader", background=True), bash("sleep 3")],
                                                                    "reader": [("Read", {"file_path": path("notes.txt")})]}),
        "nested-helpers": ("use helpers of helpers", {"main": [helper("middle")], "middle": [helper("inner")], "inner": [("Read", {"file_path": path("notes.txt")})]}),
        "message": ("send a message", {"main": [helper("reader"), load("SendMessage"), ("SendMessage", {"to": "{{helper}}", "summary": "more", "message": "SCRIPT:more please"}), bash("sleep 3")],
                                       "reader": [("Read", {"file_path": path("README.md")})], "more": [("Read", {"file_path": path("notes.txt")})]}),
        "web": ("read a page", {"main": [load("WebFetch"), ("WebFetch", {"url": server + "/page", "prompt": "summarise"}), ("WebFetch", {"url": "http://127.0.0.1:9/none", "prompt": "summarise"})]}),
        "attached-file": ("look at @notes.txt", {"main": []}),
    }


class Recorder:
    """Answers every hook event with "no objection" and keeps it."""

    def __init__(self):
        self.events: list[dict] = []
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                recorder.events.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_port
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def record(claude: str, sessions: Callable = sessions, files: dict[str, str] = FILES) -> dict[str, list[dict]]:
    """Play every session once. Returns the events of each, in the order in which they came."""
    result = {}
    for name in sessions(Path(), ""):
        work = Path(tempfile.mkdtemp(prefix="vaaf-record-")).resolve()
        project = work / "project"
        project.mkdir()
        for file, text in files.items():
            (project / file).write_text(text, encoding="utf-8", newline="\n")
        recorder, model = Recorder(), ScriptedModel()
        try:
            with CaptureServer({"/page": "<p>hello</p>"}) as server:
                prompt, model.scripts = sessions(project, server.url)[name]
                settings = work / "settings.json"
                settings.write_text(json.dumps(merge_settings({}, enforce=True, port=recorder.port)), encoding="utf-8")
                environment = clean_environment() | server.client_environment() | {
                    "ANTHROPIC_BASE_URL": model.url, "ANTHROPIC_API_KEY": "scripted-model", "CLAUDE_CONFIG_DIR": str(work / "config"),
                    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "CLAUDE_CODE_USE_POWERSHELL_TOOL": "1", "VAAF_HOOK_TOKEN": "recording"}
                outcome = run_claude(f"{prompt}\n\nSCRIPT:main", project, settings, environment, Options(claude, scripted=True, timeout=90), threading.Event())
                if outcome["status"] != "finished":
                    raise RuntimeError(f"{name}: {outcome}")
                text = json.dumps(anonymous({"events": recorder.events}, work), ensure_ascii=False)
                text = text.replace("<run>-", "C--run-").replace("<run>", json.dumps(FOLDER)[1:-1]).replace("<temp>", json.dumps(r"C:\temp")[1:-1])
                text = text.replace(server.url.rpartition(":")[2], "5000")
                result[name] = json.loads(text)["events"]
        finally:
            recorder.close()
            model.close()
            shutil.rmtree(work, ignore_errors=True)
    return result


# ------------------------------------------------------------ comparing versions

def shape(value, path: str = "") -> set[str]:
    """Which fields there are, and of which type. Not what is in them."""
    if isinstance(value, dict):
        return {entry for key, item in value.items() for entry in shape(item, f"{path}.{key}" if path else key)} or {f"{path}: empty object"}
    if isinstance(value, list):
        return {entry for item in value for entry in shape(item, f"{path}[]")} or {f"{path}: empty list"}
    kind = {str: "text", bool: "yes/no", int: "number", float: "number", type(None): "null"}[type(value)]
    return {f"{path}: {kind}"}


def shapes(recording: dict[str, list[dict]]) -> dict[str, set[str]]:
    """For each kind of event and tool, all fields that occurred."""
    result: dict[str, set[str]] = {}
    for events in recording.values():
        for event in events:
            name = " ".join(filter(None, (event["hook_event_name"], event.get("tool_name"))))
            result.setdefault(name, set()).update(shape(event))
    return result


def differences(old: dict[str, list[dict]], new: dict[str, list[dict]]) -> list[str]:
    before, now, found = shapes(old), shapes(new), []
    for name in sorted(before | now):
        if name not in now:
            found.append(f"{name}: no longer sent")
        elif name not in before:
            found.append(f"{name}: new")
        else:
            found += [f"{name}: gone: {entry}" for entry in sorted(before[name] - now[name])]
            found += [f"{name}: new: {entry}" for entry in sorted(now[name] - before[name])]
    return found


def read_fixtures(folder: Path = FIXTURES) -> dict[str, list[dict]]:
    return {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in sorted(folder.glob("*.json")) if path.name != "version.json"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.record_hook_events", description="Record or compare the hook events of Claude Code.")
    parser.add_argument("--claude", default=os.environ.get("VAAF_CLAUDE_BIN") or shutil.which("claude"), help="the Claude Code program")
    parser.add_argument("--check", action="store_true", help="only compare with the fixtures")
    args = parser.parse_args(argv)
    if not args.claude:
        parser.error("Claude Code was not found. Use --claude or VAAF_CLAUDE_BIN")
    version = subprocess.run([args.claude, "--version"], capture_output=True, text=True, check=True).stdout.strip()
    recording = record(args.claude)
    print(f"{version}: {sum(map(len, recording.values()))} events in {len(recording)} sessions")
    if args.check:
        found = differences(read_fixtures(), recording)
        print("\n".join(found) or "The same fields as in the fixtures.")
        return 1 if found else 0
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for name, events in recording.items():
        (FIXTURES / f"{name}.json").write_text(json.dumps(events, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    (FIXTURES / "version.json").write_text(json.dumps({"claude_code": version, "platform": sys.platform}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"Written to {FIXTURES}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
