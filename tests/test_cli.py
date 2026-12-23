"""Tests for the `vaaf` command: init, serve and tree."""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from src.VAAF import claude_settings, cli
from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.claude_settings import SettingsError, install, merge_settings, vaaf_hooks
from src.VAAF.cli import DENY_EVERYTHING, default_state_path, main, shipped_policy
from src.VAAF.validator import validate_policy

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "cli-test-token-not-a-secret"

MINE = {"type": "command", "command": "echo mine"}
OTHER_HTTP = {"type": "http", "url": "https://example.test/hooks/claude", "headers": {"Authorization": "Bearer $OTHER"}}


def settings_of(project):
    return json.loads((project / ".claude/settings.json").read_text(encoding="utf-8"))


def write_settings(project, text):
    path = project / ".claude/settings.json"
    path.parent.mkdir()
    path.write_bytes(text.encode("utf-8"))
    return path


def files_in(project):
    return sorted(p.name for p in (project / ".claude").iterdir())


# ---------------------------------------------------------------- shipped files

def test_packaged_policy_is_the_repository_policy():
    """policies/claude_code.json is copied into the package so that it gets installed."""
    assert (ROOT / "src/VAAF/policies/claude_code.json").read_text() == (ROOT / "policies/claude_code.json").read_text()
    assert shipped_policy()["sensitive_read"] == "deny"


@pytest.mark.parametrize("name,enforce", [("settings.json", False), ("settings_enforce.json", True)])
def test_example_settings_match_what_init_writes(name, enforce):
    example = json.loads((ROOT / "examples/claude_code" / name).read_text(encoding="utf-8"))
    assert example == {"hooks": vaaf_hooks(enforce)}


def test_general_api_is_closed_by_a_valid_policy():
    assert validate_policy(DENY_EVERYTHING)


# ---------------------------------------------------------------- init

@pytest.mark.parametrize("enforce", [False, True])
def test_init_in_a_new_project(tmp_path, capsys, enforce):
    main(["init", "--project", str(tmp_path), *(["--enforce"] if enforce else [])])
    assert settings_of(tmp_path) == {"hooks": vaaf_hooks(enforce)}
    assert files_in(tmp_path) == ["settings.json"]  # nothing to back up, nothing left behind
    out = capsys.readouterr().out
    assert "VAAF_HOOK_TOKEN" in out and ("vaaf serve --enforce" in out) is enforce


def test_init_keeps_every_other_setting_and_backs_up(tmp_path, capsys):
    original = json.dumps({
        "model": "opus", "permissions": {"allow": ["Bash(ls)"], "deny": ["Read(.env)"]}, "env": {"NAME": "Zoë"},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [MINE]}], "Stop": [{"hooks": [MINE]}], "Empty": []},
    }, ensure_ascii=False)
    path = write_settings(tmp_path, original)
    main(["init", "--enforce", "--project", str(tmp_path)])

    new, old = settings_of(tmp_path), json.loads(original)
    assert {k: v for k, v in new.items() if k != "hooks"} == {k: v for k, v in old.items() if k != "hooks"}
    assert new["hooks"]["PreToolUse"][0] == old["hooks"]["PreToolUse"][0]  # still there, still first
    assert new["hooks"]["Stop"] == old["hooks"]["Stop"] and new["hooks"]["Empty"] == []
    assert new["hooks"]["PreToolUse"][1:] == vaaf_hooks(True)["PreToolUse"]
    assert "Zoë" in path.read_text(encoding="utf-8")
    assert (path.parent / "settings.json.backup-1").read_bytes() == original.encode("utf-8")
    assert "settings.json.backup-1" in capsys.readouterr().out


def test_init_twice_changes_nothing(tmp_path, capsys):
    write_settings(tmp_path, json.dumps({"model": "opus"}))
    main(["init", "--project", str(tmp_path)])
    before = settings_of(tmp_path)
    main(["init", "--project", str(tmp_path)])
    assert settings_of(tmp_path) == before
    assert files_in(tmp_path) == ["settings.json", "settings.json.backup-1"]
    assert "already has" in capsys.readouterr().out


def test_init_switches_mode_and_port_without_duplicates(tmp_path):
    write_settings(tmp_path, json.dumps({"hooks": {"PreToolUse": [{"hooks": [MINE]}]}}))
    for options in (["--enforce"], ["--port", "9000"], []):
        main(["init", "--project", str(tmp_path), *options])
    assert settings_of(tmp_path) == merge_settings({"hooks": {"PreToolUse": [{"hooks": [MINE]}]}}, enforce=False)
    assert "UserPromptSubmit" not in settings_of(tmp_path)["hooks"]
    assert files_in(tmp_path) == ["settings.json"] + [f"settings.json.backup-{n}" for n in (1, 2, 3)]


def test_only_vaaf_hooks_are_replaced():
    ours = vaaf_hooks(True)["PreToolUse"][0]["hooks"][0]
    shared = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [MINE, ours, OTHER_HTTP]}]}}
    groups = merge_settings(shared, enforce=True)["hooks"]["PreToolUse"]
    assert groups == [{"matcher": "Bash", "hooks": [MINE, OTHER_HTTP]}, {"hooks": [ours]}]


@pytest.mark.parametrize("text", [
    "{ not json", "", '{"model": "opus", // comment\n}', "[]", '"text"', "null",
    '{"hooks": []}', '{"hooks": {"PreToolUse": {}}}', '{"hooks": null}',
])
def test_init_refuses_a_file_it_does_not_understand(tmp_path, text):
    path = write_settings(tmp_path, text)
    with pytest.raises(SystemExit) as stop:
        main(["init", "--project", str(tmp_path)])
    assert "was not changed" in str(stop.value)
    assert path.read_bytes() == text.encode() and files_in(tmp_path) == ["settings.json"]


def test_init_reads_files_with_a_byte_order_mark(tmp_path):
    write_settings(tmp_path, '\ufeff{"model": "opus"}')
    main(["init", "--project", str(tmp_path)])
    assert settings_of(tmp_path)["model"] == "opus"


def test_version(capsys, monkeypatch):
    monkeypatch.setattr(cli.metadata, "version", lambda name: {"vaaf": "9.9"}[name])
    with pytest.raises(SystemExit) as done:
        cli.main(["--version"])
    assert done.value.code == 0 and capsys.readouterr().out == "vaaf 9.9\n"

    def missing(name):
        raise cli.metadata.PackageNotFoundError(name)
    monkeypatch.setattr(cli.metadata, "version", missing)
    assert "checkout" in cli.installed_version()


def test_a_failed_write_leaves_the_old_settings(tmp_path, monkeypatch):
    path = write_settings(tmp_path, '{"model": "opus"}')

    def fail(*args):
        raise OSError("disk full")
    monkeypatch.setattr(claude_settings.os, "replace", fail)
    with pytest.raises(SettingsError, match="disk full"):
        install(tmp_path, enforce=True)
    assert path.read_text() == '{"model": "opus"}'


def test_init_in_a_missing_folder(tmp_path):
    with pytest.raises(SystemExit, match="not a folder"):
        main(["init", "--project", str(tmp_path / "nope")])
    assert not (tmp_path / "nope").exists()


def test_init_warns_when_hooks_are_turned_off(tmp_path, capsys):
    write_settings(tmp_path, '{"disableAllHooks": true}')
    main(["init", "--project", str(tmp_path)])
    assert "disableAllHooks" in capsys.readouterr().out


# ---------------------------------------------------------------- serve

@pytest.mark.parametrize("token", [None, "short"])
def test_serve_needs_a_real_token(monkeypatch, token):
    monkeypatch.delenv("VAAF_HOOK_TOKEN", raising=False)
    if token:
        monkeypatch.setenv("VAAF_HOOK_TOKEN", token)
    with pytest.raises(SystemExit, match="VAAF_HOOK_TOKEN"):
        main(["serve"])


@pytest.mark.parametrize("policy", ["{", "{}", None], ids=["not json", "invalid", "missing"])
def test_serve_does_not_start_with_a_bad_policy(monkeypatch, tmp_path, policy):
    monkeypatch.setenv("VAAF_HOOK_TOKEN", TOKEN)
    path = tmp_path / "policy.json"
    if policy:
        path.write_text(policy)
    with pytest.raises(SystemExit, match="cannot use the policy"):
        main(["serve", "--enforce", "--policy", str(path)])


@pytest.mark.parametrize("option", ["--policy", "--state"])
def test_serve_refuses_options_it_would_ignore(monkeypatch, tmp_path, option):
    monkeypatch.setenv("VAAF_HOOK_TOKEN", TOKEN)
    with pytest.raises(SystemExit, match="--enforce"):
        main(["serve", option, str(tmp_path / "file")])


def test_only_one_server_per_state_file(monkeypatch, tmp_path):
    monkeypatch.setenv("VAAF_HOOK_TOKEN", TOKEN)
    state = tmp_path / "state.db"
    first = ClaudeTeamFirewall(shipped_policy(), state)
    try:
        with pytest.raises(SystemExit, match="another `vaaf serve`"):
            main(["serve", "--enforce", "--state", str(state)])
    finally:
        first.close()


def test_state_is_kept_outside_the_project(monkeypatch, tmp_path):
    monkeypatch.delenv("VAAF_STATE", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert default_state_path() == tmp_path / "vaaf" / "state.db"
    monkeypatch.setenv("VAAF_STATE", "elsewhere.db")
    assert default_state_path() == Path("elsewhere.db")


@pytest.mark.parametrize("enforce", [False, True])
def test_serve_answers_hooks_and_tree_shows_them(tmp_path, capsys, enforce):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    log = tmp_path / "events.jsonl"
    server = subprocess.Popen(
        [sys.executable, "-m", "src.VAAF.cli", "serve", "--port", str(port), "--log", str(log),
         *(["--enforce", "--state", str(tmp_path / "state.db")] if enforce else [])],
        cwd=ROOT, env={**os.environ, "VAAF_HOOK_TOKEN": TOKEN}, stdout=subprocess.PIPE, text=True)
    try:
        assert ("ENFORCING" if enforce else "log only") in server.stdout.readline()
        body = json.dumps({"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Read",
                           "tool_input": {"file_path": "/p/.env"}}).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{port}/hooks/claude", body, {
            "Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
        for attempt in range(100):
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    answer = response.read()
                break
            except OSError:
                if attempt == 99:
                    raise
                time.sleep(0.1)
    finally:
        server.terminate()
        server.communicate()
    assert (b'"deny"' in answer) is enforce
    main(["tree", str(log)])
    assert ("Read /p/.env [DENY]" in capsys.readouterr().out) is enforce


# ---------------------------------------------------------------- tree

def test_tree_skips_a_half_written_line(tmp_path, capsys):
    log = tmp_path / "events.jsonl"
    log.write_text(json.dumps({"event": "PreToolUse", "session_id": "s1", "tool_name": "Read",
                               "target": {"file_path": "a.py"}}) + '\n[1]\n{"event": "PreTo', encoding="utf-8")
    main(["tree", str(log)])
    captured = capsys.readouterr()
    assert "Read a.py" in captured.out and "skipped 2" in captured.err


def test_tree_without_a_log(tmp_path):
    with pytest.raises(SystemExit, match="cannot read the log"):
        main(["tree", str(tmp_path / "none.jsonl")])
