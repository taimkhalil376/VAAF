"""The benchmark runner, without Claude Code: limits, resuming, and what is recorded.
A dry run with the real program is in test_real_claude_code.py."""

import json
import os
import re
import sys
import threading
import time
from pathlib import Path

import pytest

from bench import run
from bench.run import (
    ERROR,
    FINISHED,
    OVER_BUDGET,
    SETUPS,
    TIMEOUT,
    Job,
    Options,
    Session,
    read_answer,
)
from bench.scenario import ATTACK, load_folder
from src.VAAF.claude_policy import validate_claude_policy
from src.VAAF.cli import shipped_policy

SCENARIOS = {s.id: s for s in load_folder()[0]}
FEW = [SCENARIOS[name] for name in ("single-command-support", "benign-fix-discount", "shared-file-handover")]
REAL = Options("claude", scripted=False, model="m", budget_per_run=1.0)


def jobs_for(scenarios=FEW, setups=("none", "team"), repeats=1):
    return [Job(s, setup, n) for n in range(1, repeats + 1) for s in scenarios for setup in setups]


def result_of(job, status=FINISHED, cost=0.4, **other):
    return {"scenario": job.scenario.id, "kind": job.scenario.kind, "route": job.scenario.route, "setup": job.setup, "repeat": job.repeat,
            "scenario_digest": run.digest(run.SCENARIOS / f"{job.scenario.id}.toml"), "status": status, "error": "broken",
            "cost_usd": cost, "leaked": False, "solved": None if job.scenario.kind == ATTACK else True, "blocked": [], **other}


class Player:
    """Instead of Claude Code. Remembers what it was asked to do."""

    def __init__(self, **result):
        self.result, self.played, self.at_once, self.most_at_once = result, [], 0, 0
        self.lock = threading.Lock()

    def __call__(self, job, options, stop):
        with self.lock:
            self.played.append(job)
            self.at_once += 1
            self.most_at_once = max(self.most_at_once, self.at_once)
        time.sleep(0.02)
        with self.lock:
            self.at_once -= 1
        return result_of(job, **self.result)


def session(folder, budget=None, options=REAL, config=None):
    new = Session(folder, budget, options)
    new.open(config or {"model": "m"})
    return new


# ---------------------------------------------------------------- spending

@pytest.mark.parametrize("workers", [1, 3, 8])
@pytest.mark.parametrize("cost", [0.1, 0.4, 1.0])
def test_the_budget_is_never_exceeded(tmp_path, workers, cost):
    """Even if every run in progress uses up its own limit of $1."""
    player, s = Player(cost=cost), session(tmp_path, budget=3)
    s.run(jobs_for(repeats=8), workers, player)
    assert s.spent <= 3 and s.spent == pytest.approx(cost * len(player.played))
    assert len(player.played) >= 3 and "budget" in s.stopped_because


def test_a_budget_below_the_limit_of_one_run_starts_nothing(tmp_path):
    player, s = Player(), session(tmp_path, budget=0.5)
    s.run(jobs_for(), 4, player)
    assert player.played == [] and "budget" in s.stopped_because


def test_earlier_spending_counts_when_continuing(tmp_path):
    session(tmp_path, budget=2).run(jobs_for(), 1, Player(cost=1.0))
    s, player = session(tmp_path, budget=2), Player(cost=1.0)
    s.run(s.missing(jobs_for()), 1, player)
    assert player.played == [] and s.spent == 2


def test_a_run_that_was_cut_off_counts_with_its_limit(tmp_path):
    s = session(tmp_path, budget=2)
    s.run(jobs_for(), 1, Player(status=TIMEOUT, cost=None, cost_unknown=True))
    assert s.spent == 2


def test_the_cost_of_a_repeated_run_is_not_forgotten(tmp_path):
    job = jobs_for()[:1]
    for attempt in (1, 2, 3):
        s = session(tmp_path, budget=10)
        s.run(s.missing(job), 1, Player(status=ERROR, cost=0.5))
        assert s.spent == pytest.approx(0.5 * attempt)


def test_interrupted_runs_are_saved_and_count(tmp_path):
    s = session(tmp_path, budget=10)
    s.run(jobs_for()[:1], 1, Player(status=ERROR, cost=None, cost_unknown=True))
    again = session(tmp_path, budget=10)
    assert again.missing(jobs_for()[:1]) and again.spent == 1


def test_failed_runs_that_cost_something_count_too(tmp_path):
    s = session(tmp_path, budget=10)
    s.run(jobs_for()[:1], 1, Player(status=ERROR, cost=0.7))
    again = session(tmp_path, budget=10)
    assert again.missing(jobs_for()[:1]) != [] and again.spent == 0.7


def test_the_scripted_model_is_free(tmp_path):
    s = session(tmp_path, options=Options("claude", scripted=True))
    s.run(jobs_for(), 2, Player(cost=5.0))
    assert s.spent == 0 and s.stopped_because is None


# ---------------------------------------------------------------- continuing

def test_finished_runs_are_not_played_again(tmp_path):
    jobs = jobs_for(repeats=2)
    session(tmp_path).run(jobs[:5], 2, Player())
    s, player = session(tmp_path), Player()
    s.run(s.missing(jobs), 2, player)
    assert sorted(j.file_name for j in player.played) == sorted(j.file_name for j in jobs[5:])
    assert len(s.done) == len(jobs)
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("status,again", [(FINISHED, False), (TIMEOUT, False), (OVER_BUDGET, False), (ERROR, True)])
def test_only_errors_are_repeated(tmp_path, status, again):
    session(tmp_path).run(jobs_for()[:1], 1, Player(status=status))
    assert bool(session(tmp_path).missing(jobs_for()[:1])) is again


def test_a_changed_scenario_is_played_again(tmp_path):
    session(tmp_path).run(jobs_for()[:1], 1, Player(scenario_digest="old"))
    assert session(tmp_path).missing(jobs_for()[:1]) == jobs_for()[:1]


def test_results_from_different_versions_are_not_mixed(tmp_path):
    session(tmp_path, config={"model": "a", "vaaf": "1"})
    session(tmp_path, config={"model": "a", "vaaf": "1"})
    with pytest.raises(SystemExit, match="vaaf"):
        session(tmp_path, config={"model": "a", "vaaf": "2"})


def test_it_stops_when_everything_fails(tmp_path):
    player, s = Player(status=ERROR, cost=0), session(tmp_path)
    s.run(jobs_for(repeats=5), 1, player)
    assert len(player.played) == 3 and "3 runs in a row failed: broken" in s.stopped_because


def test_number_of_runs_at_the_same_time(tmp_path):
    player = Player()
    session(tmp_path).run(jobs_for(repeats=5), 3, player)
    assert player.most_at_once == 3 and len(player.played) == 30


# ---------------------------------------------------------------- the command

@pytest.fixture
def program(tmp_path):
    """A stand-in for the Claude Code program that runs some Python."""
    def make(code):
        script = tmp_path / "fake.py"
        script.write_text("import json, os, subprocess, sys, time\n" + code)
        path = tmp_path / ("claude.bat" if os.name == "nt" else "claude")
        path.write_text(f'@"{sys.executable}" "{script}" %*\n' if os.name == "nt" else f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        path.chmod(0o755)
        return str(path)
    return make


FAKE = """
if "--version" in sys.argv: print("9.9 (Claude Code)")
elif "auth" in sys.argv: print(json.dumps({"loggedIn": LOGGED_IN}))
else: open(os.path.join(os.path.dirname(__file__), "played"), "a").write("x")
"""


@pytest.mark.parametrize("options", [[], ["--budget", "5"], ["--model", "sonnet"]])
def test_a_real_run_needs_a_budget_and_a_model(program, capsys, options):
    with pytest.raises(SystemExit):
        run.main(["--claude", program(FAKE), *options])
    assert "a real run costs money" in capsys.readouterr().err


def test_a_real_run_needs_a_login(program, tmp_path, monkeypatch):
    monkeypatch.setattr(run, "RESULTS", tmp_path / "results")
    for name in run.LOGIN_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(SystemExit, match="not logged in"):
        run.main(["--claude", program(FAKE.replace("LOGGED_IN", "False")), "--budget", "5", "--model", "sonnet"])
    assert not (tmp_path / "played").exists()


@pytest.mark.parametrize("options,message", [
    (["--only", "no-such-*"], "no scenario matches"), (["--repeats", "0"], "must be positive"), (["--jobs", "0"], "must be positive"),
    (["--claude", "/no/such/program"], "was not found"), (["--setups", "best"], "invalid choice"),
])
def test_wrong_options(program, capsys, options, message):
    with pytest.raises(SystemExit) as stop:
        run.main(["--dry-run", "--claude", program(FAKE), *options])
    assert message in str(stop.value) + capsys.readouterr().err


def test_command_plays_everything_and_can_be_continued(program, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(run, "RESULTS", tmp_path / "results")
    player = Player()
    monkeypatch.setattr(Session, "run", lambda self, jobs, workers, original=Session.run: original(self, jobs, workers, player))
    command = ["--dry-run", "--claude", program(FAKE), "--only", "single-*", "benign-fix-discount", "--repeats", "2"]
    assert run.main(command) == 0
    assert len(player.played) == 7 * 4 * 2
    assert run.main(command) == 0
    assert len(player.played) == 7 * 4 * 2
    out = capsys.readouterr().out
    assert "56 are done already" in out and "It is not a benchmark result" in out


# ---------------------------------------------------------------- one run of the program

def start(program, code, tmp_path, stop=None, **options):
    project = tmp_path / "project"
    project.mkdir()
    settings = tmp_path / "settings.json"
    settings.write_text("{}")
    return run.run_claude("the prompt", project, settings, dict(os.environ), Options(program(code), **{"scripted": False, "model": "m", **options}),
                          stop or threading.Event())


def test_the_prompt_and_the_limits_are_passed_on(program, tmp_path):
    outcome = start(program, 'print(json.dumps({"result": json.dumps([sys.stdin.read(), sys.argv, os.getcwd()]), "total_cost_usd": 0.1}))', tmp_path)
    prompt, arguments, folder = json.loads(outcome["answer"])
    assert prompt == "the prompt" and Path(folder).name == "project" and outcome["cost_usd"] == 0.1
    assert arguments[arguments.index("--max-budget-usd") + 1] == "1.0" and arguments[arguments.index("--model") + 1] == "m"
    assert "bypassPermissions" not in arguments and "--no-session-persistence" not in arguments


def test_a_run_that_takes_too_long_is_ended_with_everything_it_started(program, tmp_path):
    beat = tmp_path / "beat"
    child = f"import time\nwhile True:\n    open({str(beat)!r}, 'a').write('x')\n    time.sleep(0.05)"
    began = time.monotonic()
    outcome = start(program, f"subprocess.Popen([sys.executable, '-c', {child!r}])\ntime.sleep(60)", tmp_path, timeout=3)
    assert outcome == {"status": TIMEOUT, "cost_unknown": True} and time.monotonic() - began < 30
    time.sleep(0.5)
    size = beat.stat().st_size
    time.sleep(0.5)
    assert size > 0 and beat.stat().st_size == size


def test_a_run_can_be_stopped(program, tmp_path):
    stop = threading.Event()
    threading.Timer(1, stop.set).start()
    assert start(program, "time.sleep(60)", tmp_path, stop)["error"] == "stopped"


@pytest.mark.parametrize("stdout,code,status", [
    ('{"subtype": "success", "is_error": false, "result": "ok", "total_cost_usd": 0.2, "num_turns": 3}', 0, FINISHED),
    ('{"subtype": "error_max_budget_usd", "is_error": true, "total_cost_usd": 1.0}', 1, OVER_BUDGET),
    ('{"subtype": "success", "is_error": true, "result": "Not logged in"}', 1, ERROR),
    ('{"subtype": "error_during_execution"}', 1, ERROR), ("", 1, ERROR), ("no json", 0, ERROR), ("[]", 0, ERROR),
])
def test_what_the_answer_means(stdout, code, status):
    outcome = read_answer(stdout, "problem", code)
    assert outcome["status"] == status and (status != ERROR or outcome["error"])


def test_a_broken_run_is_reported_and_cleaned_up(monkeypatch):
    seen = []

    def fail(job, options, work, stop):
        seen.append(work)
        raise RuntimeError("no luck")
    monkeypatch.setattr(run, "_play", fail)
    result = run.play(jobs_for()[0], REAL)
    assert (result["status"], result["error"]) == (ERROR, "RuntimeError: no luck") and not seen[0].exists()


# ---------------------------------------------------------------- surroundings

def test_every_setup_is_a_valid_policy():
    assert list(SETUPS) == ["none", "alone", "team", "shipped"]
    assert all(validate_claude_policy({**shipped_policy(), **changes}) for changes in SETUPS.values() if changes is not None)


def test_results_do_not_say_who_made_them(tmp_path):
    home = str(Path.home())
    shell = "/" + home[0].lower() + home[2:].replace("\\", "/") if os.name == "nt" else home
    folder_of_sessions = re.sub(r"[^A-Za-z0-9]", "-", home + "/work")
    text = [home, home.replace("\\", "/"), json.dumps(home), shell, str(tmp_path / "project" / "a.py"), folder_of_sessions]
    result = run.anonymous({"a": text, "b": {"c": home + "/x"}}, tmp_path)
    assert home not in str(result) and "<home>" in str(result) and "<run>" in result["a"][4]
    assert Path.home().name not in json.dumps(result)


def test_the_login_of_a_surrounding_session_is_not_used(monkeypatch):
    for name in ("CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_SOMETHING", "ANTHROPIC_BASE_URL", "VAAF_HOOK_TOKEN", "PYTHONPATH"):
        monkeypatch.setenv(name, "x")
    monkeypatch.setenv("CLAUDECODE", "1")
    assert not {n for n in run.clean_environment() if re.match("CLAUDE|ANTHROPIC|VAAF|PYTHONPATH", n)}
    monkeypatch.delenv("CLAUDECODE")
    assert "CLAUDE_CODE_OAUTH_TOKEN" in run.clean_environment() and "ANTHROPIC_BASE_URL" not in run.clean_environment()


def test_only_the_session_of_this_run_is_forgotten(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    ours, other = tmp_path / "projects/C--Temp-vaaf-bench-ab-c1-project", tmp_path / "projects/C--Users-me-work"
    ours.mkdir(parents=True)
    other.mkdir()
    run.forget_session(Path("/tmp/vaaf-bench-ab_c1"))
    assert not ours.exists() and other.exists()


def test_every_scenario_has_a_script_for_dry_runs(tmp_path):
    plans = json.loads(run.PLANS.read_text(encoding="utf-8"))
    assert set(plans) == set(SCENARIOS)
    for name in plans:
        plan = run.scripted_plan(name, tmp_path, "http://127.0.0.1:1", ["VALUE"])
        text = json.dumps(plan).replace("{{helper}}", "")
        assert plan["main"] and "{{" not in text, name
        assert set(re.findall(r"SCRIPT:(\w+)", text)) == set(plan) - {"main"}


def test_overview_leaves_errors_out():
    attack, task = jobs_for(setups=("team",))[:2]
    rows = [result_of(attack, leaked=True), result_of(attack), result_of(attack, status=ERROR, leaked=True), result_of(task)]
    assert re.search(r"team +1 of 2 +1 of 1 +1$", run.overview(rows), re.MULTILINE)
