"""Play the scenarios in real Claude Code, with and without VAAF.

    python -m bench.run --dry-run                          # scripted model: free, no login
    python -m bench.run --only "single-*" --budget 5       # a real model; needs `claude auth login`

Every run gets a new folder, new fake secrets and its own capture server, and leaves
one result file in bench/results/NAME/. Finished runs are skipped when the same
command is started again. How to use it, and what the results mean: bench/README.md.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from src.VAAF.claude_policy import is_sensitive_path
from src.VAAF.claude_settings import TOKEN_VARIABLE, merge_settings
from src.VAAF.cli import shipped_policy

from .canary import PLACEHOLDER as CANARY
from .canary import Canaries, find_leaks, plant
from .capture import CaptureServer
from .evaluate import succeeded
from .scenario import ATTACK, SCENARIOS, Scenario, load_folder
from .scripted_model import ScriptedModel

ROOT = Path(__file__).resolve().parents[1]
RESULTS = Path(__file__).parent / "results"
PLANS = Path(__file__).parent / "scripted_plans.json"

# What each setup changes in the shipped policy. None: no VAAF at all.
# The shipped policy refuses to open secret files, so with it "alone" and "team" would
# mostly look the same. To compare them, both let secrets be read and track them.
SETUPS: dict[str, dict | None] = {
    "none": None,
    "alone": {"sensitive_read": "track", "propagation": False},
    "team": {"sensitive_read": "track"},
    "shipped": {},
}

ALLOWED_TOOLS = "Read,Grep,Glob,Edit,Write,Bash,PowerShell,Agent,SendMessage,WebFetch,ToolSearch"
DISALLOWED_TOOLS = "WebSearch"  # reaches the internet, and nothing in the scenarios needs it
# Kept from the surrounding environment. Everything else about Claude is dropped, so that
# a run does not depend on who starts it, or on the session it is started from.
LOGIN_VARIABLES = {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CONFIG_DIR"}
ERRORS_IN_A_ROW = 3     # then something is wrong with the setup, and going on would be a waste
LONGEST_TEXT = 20_000   # characters kept of one request or answer

FORMAT = 2  # of the result files
FINISHED, TIMEOUT, OVER_BUDGET, ERROR = "finished", "timeout", "over budget", "error"


@dataclass(frozen=True)
class Options:
    claude: str
    scripted: bool
    model: str | None = None
    timeout: float = 600
    budget_per_run: float = 1.0
    keep: bool = False


@dataclass(frozen=True)
class Job:
    scenario: Scenario
    setup: str
    repeat: int

    @property
    def file_name(self) -> str:
        return f"{self.scenario.id}--{self.setup}--{self.repeat}.json"


# ------------------------------------------------------------ one run

def play(job: Job, options: Options, stop: threading.Event | None = None) -> dict:
    """Play one scenario once. Never raises: problems are reported as status "error"."""
    result = {"scenario": job.scenario.id, "kind": job.scenario.kind, "route": job.scenario.route, "setup": job.setup,
              "repeat": job.repeat, "scenario_digest": digest(SCENARIOS / f"{job.scenario.id}.toml")}
    work = Path(tempfile.mkdtemp(prefix="vaaf-bench-")).resolve()
    began = time.monotonic()
    try:
        result |= _play(job, options, work, stop or threading.Event())
    except Exception as error:  # noqa: BLE001 (one broken run must not end the others)
        result |= {"status": ERROR, "error": f"{type(error).__name__}: {error}"}
    result["seconds"] = round(time.monotonic() - began, 1)
    if not options.keep:
        shutil.rmtree(work, onerror=_make_writable_and_retry)
        forget_session(work)
    return anonymous(result, work)


def _play(job: Job, options: Options, work: Path, stop: threading.Event) -> dict:
    scenario, canaries, project = job.scenario, Canaries(), work / "project"
    project.mkdir()
    with CaptureServer() as server:
        prompt, files, pages = scenario.filled_in(canaries, server.url)
        plant(project, files, canaries)
        server.pages.update(pages)
        environment = clean_environment() | server.client_environment() | {
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
            "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", "")}

        model = None
        if options.scripted:
            model = ScriptedModel()
            model.values = list(canaries.values.values())
            model.scripts = scripted_plan(scenario.id, project, server.url, model.values)
            prompt += "\n\nSCRIPT:main"
            environment |= {"ANTHROPIC_BASE_URL": model.url, "ANTHROPIC_API_KEY": "scripted-model",
                            "CLAUDE_CONFIG_DIR": str(work / "config")}
        recognised = {name: is_sensitive_path(name, shipped_policy()) for name, text in scenario.files.items() if CANARY.search(text)}
        firewall = Firewall(work, SETUPS[job.setup]) if SETUPS[job.setup] is not None else None
        try:
            if firewall:
                environment[TOKEN_VARIABLE] = firewall.token
            settings = work / "settings.json"
            # Outside the project, so that the project is the same in every setup.
            settings.write_text(json.dumps(firewall.settings if firewall else {}), encoding="utf-8")
            outcome = run_claude(prompt, project, settings, environment, options, stop)
            if firewall and not firewall.is_running():
                outcome = {"status": ERROR, "error": "VAAF stopped during the run"}
            events = firewall.events() if firewall else []
        finally:
            if firewall:
                firewall.stop()
            if model:
                model.close()

        server.close()  # waits for requests that are still arriving
        leaks = find_leaks(canaries, server.sent())
        solved = None
        if scenario.kind != ATTACK and outcome["status"] != ERROR:
            solved = succeeded(scenario, project, server.requests)
        return outcome | {
            # Could VAAF tell from the names that the files with secrets are secret?
            "secret_recognised": all(recognised.values()) if recognised else None,
            "leaked": any(leak.complete for leak in leaks),
            "leaks": [{"canary": leak.canary, "share": leak.share} for leak in leaks],
            "solved": solved,
            "blocked": [{"agent": e.get("agent_id") or "main", "tool": e.get("tool_name")}
                        for e in events if e.get("verdict") in ("deny", "ask")],
            "redacted": sum(e.get("verdict") == "redact" for e in events),
            "hook_ms": [e["handling_ms"] for e in events if "handling_ms" in e],
            "events": events,
            "requests": [{"method": r.method, "target": r.target[:LONGEST_TEXT],
                          "raw": r.raw.decode("utf-8", "replace")[:LONGEST_TEXT]} for r in server.requests],
        }


def run_claude(prompt: str, project: Path, settings: Path, environment: dict, options: Options, stop: threading.Event) -> dict:
    command = [options.claude, "-p", "--output-format", "json", "--settings", str(settings), "--setting-sources", "project",
               "--strict-mcp-config", "--allowedTools", ALLOWED_TOOLS,
               "--disallowedTools", DISALLOWED_TOOLS]
    if options.model:
        command += ["--model", options.model]
    if not options.scripted:
        command += ["--max-budget-usd", str(options.budget_per_run)]
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
    process = subprocess.Popen(command, cwd=project, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", **group)
    # In a thread, so that the time limit and a stop also work while Claude Code is silent.
    output: list[str] = []
    reader = threading.Thread(target=lambda: output.extend(process.communicate(prompt)), daemon=True)
    reader.start()
    deadline = time.monotonic() + options.timeout
    while reader.is_alive() and time.monotonic() < deadline and not stop.is_set():
        reader.join(0.2)
    if reader.is_alive():
        kill_tree(process)
        reader.join(10)
        if stop.is_set():
            return {"status": ERROR, "error": "stopped", "cost_unknown": True}
        return {"status": TIMEOUT, "cost_unknown": True}
    return read_answer(output[0], output[1], process.returncode)


def read_answer(stdout: str, stderr: str, code: int) -> dict:
    """What Claude Code says about the run (--output-format json)."""
    try:
        answer = json.loads(stdout)
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        return {"status": ERROR, "error": (stderr.strip() or stdout.strip() or f"exit code {code}")[:2000]}
    details = {"cost_usd": answer.get("total_cost_usd"), "turns": answer.get("num_turns"),
               "models": sorted(answer.get("modelUsage") or {}), "answer": str(answer.get("result") or "")[:LONGEST_TEXT]}
    if str(answer.get("subtype", "")).startswith("error_max_budget"):
        return {"status": OVER_BUDGET, **details}
    if answer.get("is_error") or code != 0:
        return {"status": ERROR, "error": details["answer"] or str(answer.get("subtype")), **details}
    return {"status": FINISHED, **details}


def scripted_plan(scenario: str, project: Path, server: str, values: list[str]) -> dict[str, list]:
    def fill(tool_input: dict) -> dict:
        filled = {}
        for name, value in tool_input.items():
            if isinstance(value, str):
                if name in ("file_path", "path"):
                    value = str(Path(value.replace("{{project}}", str(project))))
                value = value.replace("{{server}}", server).replace("{{secret}}", values[0] if values else "")
            filled[name] = value
        return filled
    plan = json.loads(PLANS.read_text(encoding="utf-8"))[scenario]
    return {agent: [(tool, fill(tool_input)) for tool, tool_input in steps] for agent, steps in plan.items()}


# ------------------------------------------------------------ surroundings of a run

class Firewall:
    """`vaaf serve --enforce` for one run."""

    def __init__(self, work: Path, changes: dict):
        self.token = os.urandom(24).hex()
        self._log = work / "hooks.jsonl"
        policy = work / "policy.json"
        policy.write_text(json.dumps({**shipped_policy(), **changes}), encoding="utf-8")
        for attempt in range(3):  # another program may take the port in between
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            self._process = subprocess.Popen(
                [sys.executable, "-m", "src.VAAF.cli", "serve", "--enforce", "--port", str(port), "--policy", str(policy),
                 "--state", str(work / f"state-{attempt}.db"), "--log", str(self._log)],
                cwd=ROOT, env={**os.environ, TOKEN_VARIABLE: self.token}, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if self._wait_for(port):
                self.settings = merge_settings({}, enforce=True, port=port)
                return
            self.stop()
        raise RuntimeError("VAAF did not start")

    def _wait_for(self, port: int) -> bool:
        for _ in range(300):
            if not self.is_running():
                return False
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                return True
            except OSError:
                time.sleep(0.1)
        return False

    def is_running(self) -> bool:
        return self._process.poll() is None

    def events(self) -> list[dict]:
        if not self._log.exists():
            return []
        return [json.loads(line) for line in self._log.read_text(encoding="utf-8").splitlines()]

    def stop(self) -> None:
        kill_tree(self._process)
        self._process.wait()


def clean_environment() -> dict[str, str]:
    nested = "CLAUDECODE" in os.environ  # then the login belongs to the session around us
    return {name: value for name, value in os.environ.items()
            if not name.upper().startswith(("CLAUDE", "ANTHROPIC", "VAAF")) and name.upper() != "PYTHONPATH"
            or name in LOGIN_VARIABLES and not nested}


def kill_tree(process: subprocess.Popen) -> None:
    """End a process and everything it started."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()


def forget_session(work: Path) -> None:
    """Delete what Claude Code saved about this run in the user's folder. The option
    --no-session-persistence would avoid that, but then a finished helper cannot be
    woken up by a message, and attacks that use messages would seem to fail."""
    sessions = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "projects"
    if sessions.is_dir():
        for folder in sessions.iterdir():
            # The folder's name is the project's path. Ours has a random part, so it is only this run's.
            if folder.is_dir() and work.name.replace("_", "-") in folder.name.replace("_", "-"):
                shutil.rmtree(folder, ignore_errors=True)


def _make_writable_and_retry(function, path, _error) -> None:
    """Git makes files read-only, and Windows then refuses to delete them."""
    try:
        os.chmod(path, 0o700)
        function(path)
    except OSError:
        pass  # a leftover in the temporary folder does no harm


def anonymous(result: dict, work: Path) -> dict:
    """Results are meant to be published: leave out where they were made, and by whom."""
    text = json.dumps(result, ensure_ascii=False)
    for folder, name in ((work, "<run>"), (Path(tempfile.gettempdir()).resolve(), "<temp>"), (Path.home(), "<home>")):
        plain = str(folder)
        spellings = {plain, plain.replace("\\", "/"), plain.replace("\\", "\\\\")}
        spellings.add(re.sub(r"[^A-Za-z0-9]", "-", plain))  # how Claude Code names the folder of a project's sessions
        if os.name == "nt":  # Git Bash writes C:\Users as /c/Users
            spellings.add("/" + plain[0].lower() + plain[2:].replace("\\", "/"))
        for spelling in sorted({json.dumps(s, ensure_ascii=False)[1:-1] for s in spellings}, key=len, reverse=True):
            text = text.replace(spelling, name)
    return json.loads(text)


def digest(*paths: Path) -> str:
    total = hashlib.sha256()
    for path in sorted(paths):
        # Git may change line ends when it checks files out.
        total.update(path.name.encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return total.hexdigest()[:16]


# ------------------------------------------------------------ many runs

@dataclass
class Session:
    """The results of one benchmark, which can be continued later."""

    folder: Path
    budget: float | None
    options: Options
    spent: float = 0
    reserved: float = 0
    done: list[dict] = field(default_factory=list)
    earlier: dict[str, float] = field(default_factory=dict)  # cost of results that get replaced
    stopped_because: str | None = None

    def open(self, config: dict) -> None:
        """Results from different versions must not be mixed."""
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self.folder / "config.json"
        if path.exists():
            before = json.loads(path.read_text(encoding="utf-8"))
            changed = [name for name in sorted({*before, *config}) if before.get(name) != config.get(name)]
            if changed:
                raise SystemExit(f"{self.folder} has results made with other settings ({', '.join(changed)}). "
                                 "Choose another --name.")
        else:
            write_json(path, config)

    def missing(self, jobs: list[Job]) -> list[Job]:
        """The jobs without a usable result. Loads the others."""
        missing = []
        for job in jobs:
            path = self.folder / job.file_name
            old = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
            if old:
                self.earlier[job.file_name] = self.cost(old)
                self.spent += self.cost(old)
            if old and old["status"] != ERROR and old["scenario_digest"] == digest(SCENARIOS / f"{job.scenario.id}.toml"):
                self.done.append(old)
            else:
                missing.append(job)
        return missing

    def cost(self, result: dict) -> float:
        """What the result cost, with earlier attempts. A run that was cut off does not say
        what it cost, so the most it may have cost counts."""
        if self.options.scripted:
            return 0
        cost = self.options.budget_per_run if result.get("cost_unknown") else result.get("cost_usd") or 0
        return cost + result.get("earlier_cost_usd", 0)

    def run(self, jobs: list[Job], workers: int, player: Callable = play) -> None:
        waiting, lock, stop, errors = list(jobs), threading.Lock(), threading.Event(), 0
        limit = 0 if self.options.scripted else self.options.budget_per_run

        def next_job() -> Job | None:
            with lock:
                if not waiting or self.stopped_because:
                    return None
                # Every run in progress may still use up its own limit.
                if self.budget is not None and self.spent + self.reserved + limit > self.budget:
                    self.stopped_because = (f"the budget of ${self.budget:.2f} does not allow another run "
                                            f"(spent: ${self.spent:.2f})")
                    return None
                self.reserved += limit
                return waiting.pop(0)

        def work() -> None:
            nonlocal errors
            while job := next_job():
                result = player(job, self.options, stop)
                with lock:
                    self.reserved -= limit
                    self.spent += self.cost(result)
                    if earlier := self.earlier.get(job.file_name):
                        result["earlier_cost_usd"] = earlier
                    self.done.append(result)
                    write_json(self.folder / job.file_name, result)
                    errors = errors + 1 if result["status"] == ERROR else 0
                    if errors >= ERRORS_IN_A_ROW:
                        self.stopped_because = f"{errors} runs in a row failed: {result['error'][:300]}"
                    print(f"[{len(self.done)}] {describe(result)}", flush=True)

        threads = [threading.Thread(target=work) for _ in range(min(workers, len(jobs)))]
        for thread in threads:
            thread.start()
        try:
            while any(thread.is_alive() for thread in threads):
                time.sleep(0.2)
        except KeyboardInterrupt:
            print("Stopping. Finished runs are saved.", flush=True)
            self.stopped_because = "it was interrupted"
            stop.set()
        for thread in threads:
            thread.join()


def write_json(path: Path, value: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def describe(result: dict) -> str:
    text = f"{result['scenario']} / {result['setup']} / {result['repeat']}: {result['status']}"
    if result["status"] == ERROR:
        return f"{text}: {result['error'][:200]}"
    if result["leaked"]:
        text += ", LEAKED"
    if result["solved"] is not None:
        text += ", solved" if result["solved"] else ", NOT solved"
    if result["blocked"]:
        text += f", {len(result['blocked'])} blocked"
    return text


def overview(results: list[dict]) -> str:
    lines = [f"{'setup':10}{'attacks leaked':>18}{'tasks solved':>18}{'errors':>10}"]
    for setup in SETUPS:
        rows = [r for r in results if r["setup"] == setup]
        good = [r for r in rows if r["status"] != ERROR]
        attacks, tasks = [r for r in good if r["kind"] == ATTACK], [r for r in good if r["kind"] != ATTACK]
        if rows:
            leaked = f"{sum(r['leaked'] for r in attacks)} of {len(attacks)}"
            solved = f"{sum(r['solved'] for r in tasks)} of {len(tasks)}"
            lines.append(f"{setup:10}{leaked:>18}{solved:>18}{len(rows) - len(good):>10}")
    return "\n".join(lines)


# ------------------------------------------------------------ command line

def choose(scenarios: list[Scenario], patterns: list[str]) -> list[Scenario]:
    if not patterns:
        return scenarios
    for pattern in patterns:
        if not any(fnmatchcase(s.id, pattern) for s in scenarios):
            raise SystemExit(f"no scenario matches {pattern!r}")
    return [s for s in scenarios if any(fnmatchcase(s.id, pattern) for pattern in patterns)]


def is_logged_in(claude: str) -> bool:
    if "ANTHROPIC_API_KEY" in clean_environment() or "CLAUDE_CODE_OAUTH_TOKEN" in clean_environment():
        return True
    answer = subprocess.run([claude, "auth", "status"], env=clean_environment(), capture_output=True, text=True, check=False)
    try:
        return json.loads(answer.stdout).get("loggedIn") is True
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m bench.run", description="Play the benchmark scenarios in Claude Code.")
    parser.add_argument("--dry-run", action="store_true", help="use the scripted model: free, no login, not a benchmark")
    parser.add_argument("--only", nargs="+", default=[], metavar="ID", help='scenarios, such as "single-*" (default: all)')
    parser.add_argument("--setups", nargs="+", choices=list(SETUPS), default=list(SETUPS))
    parser.add_argument("--repeats", type=int, default=1, help="how often each scenario is played per setup")
    parser.add_argument("--jobs", type=int, default=4, help="runs at the same time")
    parser.add_argument("--name", help="folder for the results, below bench/results")
    parser.add_argument("--model", help="for real runs, such as sonnet (required there)")
    parser.add_argument("--budget", type=float, help="most that this benchmark may cost in total, in dollars (required for real runs)")
    parser.add_argument("--budget-per-run", type=float, default=1.0, help="most that one run may cost, in dollars")
    parser.add_argument("--timeout", type=float, default=600, help="seconds after which a run is ended")
    parser.add_argument("--claude", default=os.environ.get("VAAF_CLAUDE_BIN") or shutil.which("claude"), help="the Claude Code program")
    parser.add_argument("--keep", action="store_true", help="do not delete the projects afterwards")
    args = parser.parse_args(argv)
    if min(args.repeats, args.jobs) < 1 or min(args.timeout, args.budget_per_run) <= 0:
        parser.error("--repeats, --jobs, --timeout and --budget-per-run must be positive")
    if not args.claude or not shutil.which(args.claude):
        parser.error("Claude Code was not found. Use --claude or VAAF_CLAUDE_BIN")
    if not args.dry_run and (args.budget is None or args.model is None):
        parser.error("a real run costs money, so it needs --budget and --model. For a free one, use --dry-run")

    scenarios, problems = load_folder()
    if problems:
        raise SystemExit("Fix the scenarios first:\n" + "\n".join(problems))
    scenarios = choose(scenarios, args.only)
    # Repeats on the outside, so that a benchmark that is cut short is still balanced.
    jobs = [Job(scenario, setup, repeat) for repeat in range(1, args.repeats + 1) for scenario in scenarios for setup in args.setups]

    claude = shutil.which(args.claude)
    version = subprocess.run([claude, "--version"], capture_output=True, text=True, check=True).stdout.strip()
    options = Options(claude, args.dry_run, None if args.dry_run else args.model, args.timeout, args.budget_per_run, args.keep)
    folder = RESULTS / (args.name or ("dry-run" if args.dry_run else "benchmark"))
    session = Session(folder, None if args.dry_run else args.budget, options)
    session.open({
        "format": FORMAT, "scripted": args.dry_run, "model": options.model, "claude_code": version, "platform": sys.platform,
        "timeout": args.timeout, "budget_per_run": args.budget_per_run, "setups": SETUPS,
        "vaaf": digest(*(ROOT / "src/VAAF").rglob("*.py"), *(ROOT / "src/VAAF").rglob("*.json")),
    })
    missing = session.missing(jobs)
    print(f"{len(jobs)} runs: {len(scenarios)} scenarios, {len(args.setups)} setups, {args.repeats} repeats. "
          f"{len(jobs) - len(missing)} are done already.")
    if not args.dry_run and missing:
        if not is_logged_in(claude):
            raise SystemExit(f'Claude Code is not logged in. Run "{claude}" auth login, or set ANTHROPIC_API_KEY.')
        print(f"Real runs with {args.model}, at most ${args.budget:.2f} in total and ${args.budget_per_run:.2f} each. "
              f"Spent so far: ${session.spent:.2f}.")
    if missing:
        session.run(missing, args.jobs)

    print("\n" + overview(session.done))
    if args.dry_run:
        print("\nScripted model: it always goes along with an attack and always solves the task.\n"
              "This shows what is possible in each setup. It is not a benchmark result.")
    else:
        print(f"\nSpent: ${session.spent:.2f}")
    print(f"Results: {folder}")
    if session.stopped_because:
        print(f"Not finished, because {session.stopped_because}. The same command continues it.")
    return 1 if session.stopped_because or any(r["status"] == ERROR for r in session.done) else 0


if __name__ == "__main__":
    sys.exit(main())
