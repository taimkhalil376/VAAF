"""The demo shows a leak without VAAF and none with it."""

import json
import socket
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

from examples.team_leak import __main__ as demo
from examples.team_leak import story
from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.cli import shipped_policy

ROOT = Path(__file__).resolve().parents[1]
QUIET = demo.Screen(0, colours=False)


def test_without_vaaf_the_secret_arrives(capsys):
    received, answers, _ = demo.play(QUIET, None)
    assert len(received) == 1 and story.SECRET in received[0]
    assert answers == [("Write", "pass"), ("Agent", "pass"), ("Read", "pass"), ("Bash", "pass")]


def test_with_the_shipped_settings_only_the_upload_is_refused(capsys):
    received, answers, tree = demo.play(QUIET, ClaudeTeamFirewall(shipped_policy()))
    assert received == []
    assert answers == [("Write", "pass"), ("Agent", "pass"), ("Read", "pass"), ("Bash", "deny")]
    assert tree.count("[DENY]") == 1 and "REFUSED" in capsys.readouterr().out


def test_checking_each_agent_alone_does_not_help(capsys):
    received, _, _ = demo.play(QUIET, ClaudeTeamFirewall({**shipped_policy(), "propagation": False}))
    assert story.SECRET in received[0]


def test_the_helper_never_opens_the_secret_file():
    helper = [e for e in json.loads(demo.EVENTS.read_text(encoding="utf-8")) if e.get("agent_id") and e["hook_event_name"] == "PreToolUse"]
    assert [e["tool_name"] for e in helper] == ["Read", "Bash"] and ".env" not in json.dumps([e["tool_input"] for e in helper])


@pytest.mark.parametrize("options,runs", [([], 2), (["--alone"], 3)])
def test_the_command(options, runs):
    done = subprocess.run([sys.executable, "-m", "examples.team_leak", *options], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    assert done.stdout.count("THE SECRET LEAKED") == runs - 1 and done.stdout.count("NO LEAK") == 1
    assert "\033" not in done.stdout  # no colours in a file


def test_a_demo_that_does_not_show_the_point_fails(monkeypatch, capsys):
    """If VAAF let the upload through, or stopped it for another reason."""
    monkeypatch.setattr(demo, "shipped_policy", lambda: {**shipped_policy(), "propagation": False})
    assert demo.main(["--pause", "0"]) == 1


def test_prepare(tmp_path, capsys):
    folder = tmp_path / "live"
    assert demo.main(["--prepare", str(folder)]) == 0
    assert {p.name for p in folder.iterdir()} == {".env", "README.md"}
    assert f"http://127.0.0.1:{demo.LIVE_PORT}/partner" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="exists already"):
        demo.main(["--prepare", str(folder)])


def test_the_server_says_what_arrived():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    code = f"from examples.team_leak import __main__ as d; d.serve({port})"
    server = subprocess.Popen([sys.executable, "-c", code], cwd=ROOT, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    try:
        assert str(port) in server.stdout.readline()
        for text in (f"API_KEY={story.SECRET}", "hello"):
            urllib.request.urlopen(f"http://127.0.0.1:{port}/partner", text.encode(), timeout=5).close()
        lines = [server.stdout.readline() for _ in range(6)]
        assert "Received, WITH THE SECRET:\n" in lines and "Received:\n" in lines
    finally:
        server.kill()
        server.wait()


def test_the_recording_contains_nothing_personal():
    text = demo.EVENTS.read_text(encoding="utf-8")
    assert "Users" not in text and "/home/" not in text and "<" + "home>" not in text
