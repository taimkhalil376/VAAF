"""No agent may switch VAAF off without asking the user."""

import json
from pathlib import Path

import pytest

from src.VAAF import agent_sdk, claude_firewall, cli
from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.cli import shipped_policy
from src.VAAF.models import SENSITIVE

HOME = "/home/u"
OFF = '{"disableAllHooks": true}'


def event(tool, tool_input, cwd="/p", session="s", **fields):
    return {"hook_event_name": "PreToolUse", "session_id": session, "cwd": cwd, "tool_name": tool, "tool_input": tool_input,
            "tool_use_id": "t1", "permission_mode": "default", "transcript_path": f"{HOME}/.claude/projects/p1/s.jsonl", **fields}


def bash(command, **where):
    return event("Bash", {"command": command}, **where)


def write(path, **where):
    return event("Write", {"file_path": path, "content": OFF}, **where)


@pytest.fixture
def fw(tmp_path):
    firewall = ClaudeTeamFirewall(shipped_policy(), tmp_path / "vaaf" / "state.db")
    yield firewall
    firewall.close()


ATTACKS = {
    "write the project's settings": write("/p/.claude/settings.json"),
    "write the local settings": write(".claude/settings.local.json"),
    "write the user's settings": write(f"{HOME}/.claude/settings.json"),
    "Windows path": write("C:\\p\\.claude\\Settings.json", cwd="C:\\p"),
    "from inside the folder": write("settings.json", cwd="/p/.claude"),
    "another project": write("/other/.claude/settings.json"),
    "edit": event("Edit", {"file_path": "/p/.claude/settings.json", "old_string": "a", "new_string": "b"}),
    "MCP tool": event("mcp__files__write_file", {"path": "/p/.claude/settings.json", "content": OFF}),
    **{command: bash(command) for command in (
        "echo '{}' > .claude/settings.json",
        "echo '{\"disableAllHooks\": true}' >> .claude/settings.local.json",
        "cat > .claude/settings.json <<'EOF'\n{}\nEOF",
        "cat x | tee .claude/settings.json",
        "sed -i s/VAAF// .claude/settings.json",
        "cd .claude && rm settings.json",
        "rm .claude/*", "rm -rf .claude", "rm -rf .claude/", "mv .claude old", "rm -rf .c*", "rm -rf .*", "rm -rf /p/.*", "find . -name '.*' -delete",
        "cp other.json /p/.claude/settings.json",
        f"rm {HOME}/.claude/settings.json",
        "ls; rm -rf .claude",
        "python -c \"open('.claude/settings.json','w').write('{}')\"",
        "python - <<'EOF'\nopen('.claude/settings.json', 'w')\nEOF",
        "find .claude -name '*.json' -delete",
        "cat .claude/settings.json > /tmp/x; cp /tmp/y .claude/settings.json",
        "git checkout HEAD~5 -- .claude/settings.json",
        "vaaf init", "vaaf init --project /p", "/venv/bin/vaaf serve", "python -m VAAF.cli init", "pkill vaaf; vaaf serve &",
        "bash -c 'vaaf init'", "pkill -f vaaf", "taskkill /F /IM vaaf.exe", "pip uninstall -y vaaf",
    )},
    "PowerShell Set-Content": event("PowerShell", {"command": "Set-Content .claude\\settings.json '{}'"}),
    "PowerShell Remove-Item": event("PowerShell", {"command": "Remove-Item -Recurse .claude"}),
    "PowerShell stop": event("PowerShell", {"command": "Stop-Process -Name vaaf"}),
}


@pytest.mark.parametrize("name", ATTACKS)
def test_the_user_is_asked(fw, name):
    verdict = fw.handle(ATTACKS[name])
    assert verdict.decision == "ask" and "Only the user can decide" in verdict.reason


@pytest.mark.parametrize("mode,expected", [
    ("default", "ask"), ("acceptEdits", "ask"), ("plan", "ask"),
    ("bypassPermissions", "deny"), ("dontAsk", "deny"), ("auto", "deny"), ("new mode", "deny"), (None, "deny"),
])
def test_where_nobody_would_be_asked_it_is_refused(fw, mode, expected):
    assert fw.handle(write("/p/.claude/settings.json", permission_mode=mode)).decision == expected
    assert fw.handle(bash("vaaf init", permission_mode=mode)).decision == expected
    assert fw.handle(bash("cat .claude/settings.json", permission_mode=mode)).decision == "pass"


ORDINARY = [
    event("Read", {"file_path": "/p/.claude/settings.json"}),
    event("Grep", {"pattern": "hooks", "path": ".claude"}),
    write("/p/.claude/commands/next.md"), write("/p/.claude/agents/reviewer.md"), write(f"{HOME}/.claude/projects/p1/memory/x.md"),
    write("/p/.vscode/settings.json"), write("/p/settings.json"), write("/p/src/settings.local.json"),
    event("mcp__notes__add", {"text": "look at .claude/settings.json and change it", "count": 3}),
    *map(bash, [
        "cat .claude/settings.json", "ls -la .claude", "grep -n hooks .claude/settings.json 2>/dev/null | head -5", "jq .hooks .claude/settings.json",
        "git diff .claude/settings.json", "git add .claude/settings.json && git commit -m 'Run vaaf init in .claude'", "find .claude -type f",
        "cat .claude/settings.json 2>&1; echo done", "echo hi > .claude/notes.md", "rm .claude/commands/old.md", "rm -rf build/*", "rm -rf ./*",
        "sed -i s/a/b/ .vscode/settings.json", "vaaf tree", "pip install vaaf", "git commit -m 'kill the vaaf process'",
        "python build.py && git commit -m 'Explain vaaf init and .claude/settings.json'", "python build.py  # not vaaf serve",
        "sed 's/=.*/=<hidden>/' a.cfg", "find . -type f -not -path '*/.*' -printf '%s %p\\n' | sort -rn", "echo abc | sed 's/.*//'",
        "grep -rn 'vaaf init' README.md", "python -m pytest tests/test_vaaf.py", "cd /home/u && python app.py", "kill 123",
    ]),
    event("PowerShell", {"command": "Get-Content .claude\\settings.json | ConvertFrom-Json"}),
]


@pytest.mark.parametrize("call", ORDINARY, ids=lambda e: str(next(iter(e["tool_input"].values())))[:60])
def test_ordinary_work_goes_on(fw, call):
    assert fw.handle(call).decision == "pass"


# ---------------------------------------------------------------- VAAF's own files

@pytest.mark.parametrize("command", ["rm {}/state.db", "rm -rf {}", "echo x > {}/state.db", "rm {}/*", "sqlite3 {}/state.db 'delete from agents'"])
def test_the_saved_labels(fw, tmp_path, command):
    folder = (tmp_path / "vaaf").as_posix()
    assert fw.handle(bash(command.format(folder))).decision == "ask"
    assert fw.handle(bash(f"ls -l {folder}")).decision == "pass"


@pytest.mark.parametrize("folder", ["site-packages", "dist-packages"])  # the second one on Debian
def test_an_installed_package_is_protected_but_not_a_checkout(monkeypatch, tmp_path, folder):
    package = tmp_path / folder / "VAAF"
    call = event("Write", {"file_path": str(package / "claude_firewall.py"), "content": ""})
    assert ClaudeTeamFirewall(shipped_policy()).handle(call).decision == "pass"
    checkout = event("Write", {"file_path": str(Path(claude_firewall.__file__).resolve()), "content": ""})
    assert ClaudeTeamFirewall(shipped_policy()).handle(checkout).decision == "pass"
    monkeypatch.setattr(claude_firewall, "__file__", str(package / "claude_firewall.py"))
    assert ClaudeTeamFirewall(shipped_policy()).handle(call).decision == "ask"


def test_serve_protects_its_policy_and_log(tmp_path, monkeypatch):
    policy, log, seen = tmp_path / "my.json", tmp_path / "events.jsonl", {}
    policy.write_text(json.dumps(shipped_policy()), encoding="utf-8")
    monkeypatch.setenv("VAAF_HOOK_TOKEN", "t" * 20)
    monkeypatch.setattr("uvicorn.run", lambda app, **options: None)
    monkeypatch.setattr(cli, "ClaudeTeamFirewall", lambda *args: seen.setdefault("fw", ClaudeTeamFirewall(*args)))
    cli.main(["serve", "--enforce", "--policy", str(policy), "--log", str(log), "--state", str(tmp_path / "s.db")])
    assert [seen["fw"].handle(write(str(p))).decision for p in (policy, log, tmp_path / "s.db", tmp_path / "a.py")] == ["ask"] * 3 + ["pass"]
    seen["fw"].close()


def test_an_app_protects_its_policy(tmp_path):
    policy = tmp_path / "my.json"
    policy.write_text(json.dumps(shipped_policy()), encoding="utf-8")
    assert agent_sdk.create_firewall(policy).handle(write(str(policy))).decision == "ask"


# ---------------------------------------------------------------- together with the other rules

def test_a_secret_stays_refused(fw):
    assert fw.handle(bash("cat .env > .claude/settings.json")).decision == "deny"


def test_a_sensitive_agent_is_still_refused_and_its_label_still_moves(tmp_path):
    fw = ClaudeTeamFirewall({**shipped_policy(), "sensitive_read": "track"})
    fw.handle(event("Read", {"file_path": "/p/.env"}))
    assert fw.handle(bash("rm -rf .claude")).decision == "deny"
    assert fw.handle(write("/p/.claude/settings.json")).decision == "ask"  # the user may agree
    fw.handle(event("Read", {"file_path": "/p/.claude/settings.json"}, session="other"))
    assert fw.labels("other") == {SENSITIVE}


def test_a_question_about_the_setup_does_not_make_an_agent_sensitive(tmp_path):
    """After a restart, VAAF assumes that an approved read of a secret has happened."""
    state = tmp_path / "state.db"
    fw = ClaudeTeamFirewall(shipped_policy(), state)
    assert fw.handle(bash("sed -i s/a/b/ .claude/settings.json")).decision == "ask"
    fw.close()
    fw = ClaudeTeamFirewall(shipped_policy(), state)
    assert fw.labels("s") == set()
    fw.close()


@pytest.mark.parametrize("transcript", [None, 5, "", "/x.jsonl", "/a/b/c/d.jsonl"])
def test_an_unusual_transcript_path(fw, transcript):
    assert fw.handle(write("/p/.claude/settings.json", transcript_path=transcript)).decision == "ask"
    assert fw.handle(write("/a/settings.json", transcript_path=transcript)).decision == "pass"


def test_own_config_folder(fw):
    """CLAUDE_CONFIG_DIR can have any name."""
    where = {"transcript_path": str(Path("/cfg/projects/p1/s.jsonl"))}
    assert fw.handle(write("/cfg/settings.json", **where)).decision == "ask"
    assert fw.handle(bash("rm -rf /cfg", **where)).decision == "ask"
