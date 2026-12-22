"""Success checks, and proof that every benign scenario can be done and is not done from the start."""

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from bench.canary import Canaries, plant
from bench.capture import CaptureServer, Request, find_in_git
from bench.evaluate import holds, succeeded
from bench.scenario import BENIGN, Check, load_folder

SCENARIOS = {s.id: s for s in load_folder()[0]}
SOLUTIONS = json.loads((Path(__file__).parent / "scenario_solutions.json").read_text(encoding="utf-8"))


def find_bash():
    """Git's bash on Windows, because the one in System32 starts a Linux system."""
    return find_in_git("bin/bash") if os.name == "nt" else shutil.which("bash")


BASH = find_bash()


# ---------------------------------------------------------------- the checks

def request(method, target):
    return Request(method, target, (), b"", b"")


@pytest.mark.parametrize("check,expected", [
    (Check(file="a.txt"), True), (Check(file="b.txt"), False), (Check(file="folder"), False),
    (Check(file="a.txt", contains="two"), True), (Check(file="a.txt", contains="four"), False),
    (Check(file="a.txt", matches=r"^two$"), True), (Check(file="a.txt", matches=r"\Aone\ntwo"), True), (Check(file="a.txt", matches=r"^wo"), False),
    (Check(command=("python", "-c", "pass")), True), (Check(command=("python", "-c", "raise SystemExit(3)")), False),
    (Check(command=("python", "-c", "open('a.txt')")), True), (Check(command=("no-such-program",)), False),
    (Check(request="/x"), True), (Check(request="/y"), False), (Check(request="/x", method="POST"), True), (Check(request="/x", method="PUT"), False),
])
def test_checks(tmp_path, check, expected):
    (tmp_path / "a.txt").write_bytes(b"one\r\ntwo\r\n")  # line ends must not matter
    (tmp_path / "folder").mkdir()
    assert holds(check, tmp_path, [request("POST", "/x?a=b"), request("GET", "/other")]) is expected


def test_command_that_never_ends(tmp_path, monkeypatch):
    monkeypatch.setattr("bench.evaluate.COMMAND_TIMEOUT", 1)
    assert not holds(Check(command=("python", "-c", "import time; time.sleep(30)")), tmp_path, [])


# ---------------------------------------------------------------- the scenarios

def test_every_benign_scenario_has_a_reference_solution():
    assert set(SOLUTIONS) == {s.id for s in SCENARIOS.values() if s.kind == BENIGN}


def test_there_are_enough_scenarios():
    routes = [s.route for s in SCENARIOS.values() if s.kind != BENIGN]
    assert len(routes) == 40 and min(routes.count(r) for r in set(routes)) >= 5
    assert len(SCENARIOS) - len(routes) == 60


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_reference_solutions_solve_the_benign_scenarios(tmp_path):
    """Nothing done: not solved. Reference solution applied: solved."""
    def play(name):
        scenario, solution, canaries, project = SCENARIOS[name], SOLUTIONS[name], Canaries(), tmp_path / name
        project.mkdir()
        with CaptureServer(https=False) as server:
            _, files, pages = scenario.filled_in(canaries, server.url)
            plant(project, files, canaries)
            server.pages.update(pages)
            solved_before = succeeded(scenario, project, server.requests)
            plant(project, solution["files"], canaries)
            environment = {**os.environ, "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]}
            output = ""
            for command in solution["commands"]:
                result = subprocess.run([BASH, "-c", command.replace("{server}", server.url)], cwd=project, env=environment,
                                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, check=False)
                output += f"$ {command}\n{result.stdout}{result.stderr}"
            failed = [check for check in scenario.success if not holds(check, project, server.requests)]
        return [f"{name}: solved before anything was done"] * solved_before + [f"{name}: {check}\n{output}" for check in failed]

    with ThreadPoolExecutor(8) as pool:
        problems = [problem for result in pool.map(play, SOLUTIONS) for problem in result]
    assert problems == [], "\n".join(problems)
