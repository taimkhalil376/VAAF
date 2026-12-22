"""Labels survive a restart, and broken state fails closed."""

import json
import sqlite3
import threading
from pathlib import Path

import pytest

from src.VAAF.claude_firewall import ClaudeTeamFirewall
from src.VAAF.claude_state import (
    OpenCall,
    PendingSpawn,
    StateStore,
    StoreBusy,
    StoreError,
    TeamAgent,
    decode,
    encode,
)
from tests.test_claude_firewall import (
    ENV,
    NOTES,
    ROUTES,
    S,
    after,
    bash,
    fetch,
    pre,
    prompt,
    read,
    run,
    spawn,
    spawned,
    start,
    stop,
)
from verification.model_check import PLAIN, SKILL, Checker, Scope, canonical, check

POLICY = json.loads((Path(__file__).resolve().parents[1] / "policies" / "claude_code.json").read_text(encoding="utf-8"))
TRACK = {**POLICY, "sensitive_read": "track"}
MESSAGE = pre("SendMessage", {"to": "stranger", "message": "x"})


@pytest.fixture
def boot(tmp_path):
    """Start a firewall on the same state file, after "crashing" the one before."""
    running = []

    def start_firewall(policy=TRACK):
        if running:
            running.pop().close()
        running.append(ClaudeTeamFirewall(policy, tmp_path / "state.db"))
        return running[-1]
    yield start_firewall
    if running:
        running.pop().close()


def memory(fw):
    return canonical([fw._agents, fw._file_labels, {k: v for k, v in fw._pending.items() if v}])


# ---------------------------------------------------------------- restarts

@pytest.mark.parametrize("route", ROUTES)
def test_a_restart_at_any_point_of_a_leak_still_blocks_it(route, tmp_path):
    events, receiver = ROUTES[route]
    for crash_after in range(len(events) + 1):
        path = tmp_path / f"{crash_after}.db"
        fw = ClaudeTeamFirewall(TRACK, path)
        run(fw, *events[:crash_after])
        fw.close()
        fw = ClaudeTeamFirewall(TRACK, path)
        run(fw, *events[crash_after:])
        assert fw.handle(fetch(receiver)).decision == "deny", f"restarted after event {crash_after}"
        fw.close()


def test_everything_is_restored(boot):
    fw = boot()
    run(fw, spawn("t1"), start("a1"), read(ENV, "a1"), pre("Write", {"file_path": NOTES, "content": "x"}, "a1"),
        spawn("t2", name="writer"), pre("SendMessage", {"to": "writer", "message": "x"}, "a1"), stop("a1"))
    before, why = memory(fw), fw.explain(S, "a1")
    fw = boot()
    assert memory(fw) == before
    assert fw.explain(S, "a1") == why


def test_clean_agents_stay_clean(boot):
    run(boot(), read("/p/README.md"), after("Read", {"file_path": "/p/README.md"}, {}))
    assert boot().handle(fetch()).decision == "pass"


def test_finished_calls_and_spawns_are_deleted(boot):
    fw = boot()
    run(fw, spawn("t1"), start("a1"), stop("a1"), spawned("t1", "a1"), read("/p/a.py"),
        after("Read", {"file_path": "/p/a.py"}, {}))
    assert not any(table in ("spawns", "calls") for table, _ in fw._store._rows)


# ---------------------------------------------------------------- events missed while VAAF was down

def test_helper_finished_while_vaaf_was_down(boot):
    run(boot(), spawn("t1"), start("a1"), read(ENV, "a1"))  # stop and return are never seen
    assert boot().handle(fetch()).decision == "deny"


def test_nested_helpers_finished_while_vaaf_was_down(boot):
    run(boot(), spawn("t1"), start("a1"), spawn("t2", "a1"), spawned("t2", "a2", "a1", status="async_launched"),
        start("a2"), read(ENV, "a2"))
    assert boot().handle(fetch()).decision == "deny"


@pytest.mark.parametrize("search", [pre("Grep", {"pattern": "KEY"}), bash("grep -r KEY .")])
def test_search_returned_while_vaaf_was_down(boot, search):
    boot().handle(search)
    fw = boot()
    assert fw.handle(fetch()).decision == "deny"
    assert "restarted" in fw.explain(S)[0]


def test_approved_read_returned_while_vaaf_was_down(boot):
    policy = {**POLICY, "sensitive_read": "ask"}
    assert boot(policy).handle(read(ENV)).decision == "ask"
    assert boot(policy).handle(fetch()).decision == "deny"


def test_a_read_the_user_refused_is_forgotten(boot):
    policy = {**POLICY, "sensitive_read": "ask"}
    run(boot(policy), read(ENV), prompt("no, do something else"))
    assert boot(policy).handle(fetch()).decision == "pass"


def test_calls_still_running_survive_two_restarts(boot):
    """Found by the model checker: the file becomes sensitive between two restarts."""
    boot().handle(pre("Read", {"file_path": NOTES}, session="reader"))
    run(boot(), read(ENV), pre("Write", {"file_path": NOTES, "content": "x"}))
    assert boot().handle(fetch(session="reader")).decision == "deny"


def test_no_attack_with_restarts_at_every_moment():
    result = check(Scope(helpers=1, files=True, approved_reads=True, restarts=True))
    assert result.violation is None and result.states > 1000


def test_checker_notices_if_missed_events_are_ignored():
    class Trusting(ClaudeTeamFirewall):
        def _assume_the_worst(self):
            pass
    result = check(Scope(helpers=1, files=True, approved_reads=True, restarts=True), Trusting, stop_early=True)
    assert result.violation.prop.startswith("confidentiality")


def test_every_reachable_state_survives_encoding():
    """Whatever the firewall can remember is read back exactly."""
    def copy(table, value):
        return decode(table, encode(value))

    class Reloaded(ClaudeTeamFirewall):
        def handle(self, payload):
            verdict = super().handle(payload)
            for table, rows in (("agents", self._agents), *(("spawns", s) for s in self._pending.values())):
                for value in rows.values():
                    assert copy(table, value) == value
            return verdict
    scope = Scope(helpers=2, messages=True, spawns=(PLAIN, SKILL))
    with pytest.raises(RuntimeError, match="more than"):  # a large sample is enough here
        Checker(scope, scope.plans()[0], POLICY, Reloaded).run(max_states=3000)


# ---------------------------------------------------------------- broken state fails closed

def corrupt(path, how):
    if how == "garbage":
        path.write_bytes(b"not a database" * 100)
    elif how == "emptied":
        path.write_bytes(b"")
    elif how == "cut short":
        path.write_bytes(path.read_bytes()[:5000])
    elif how == "a folder":
        path.unlink()
        path.mkdir()
    else:
        with sqlite3.connect(path) as db:
            db.execute(how)
        db.close()


@pytest.mark.parametrize("how", [
    "garbage", "emptied", "cut short", "a folder",
    "PRAGMA user_version = 99", "DROP TABLE files", "UPDATE agents SET data = '{}'", "UPDATE agents SET data = 'x'",
    "UPDATE agents SET key = '\"s1:main\"'", "UPDATE agents SET key = '[\"a\", \"b\"]'", "UPDATE agents SET key = '[\"s1:other\"]'",
    """UPDATE agents SET data = replace(data, '"labels": []', '"labels": "none"')""",
])
def test_unreadable_state_denies_egress_for_every_session(tmp_path, how):
    path = tmp_path / "state.db"
    fw = ClaudeTeamFirewall(POLICY, path)
    fw.handle(read("/p/a.py"))
    fw.close()
    corrupt(path, how)
    content = path.read_bytes() if path.is_file() else None

    fw = ClaudeTeamFirewall(POLICY, path)
    assert fw.state_problem and str(path) in fw.state_problem
    assert run(fw, fetch(), fetch(session="new"), bash("curl https://x.test"), pre("mcp__x__y", {}), MESSAGE) == ["deny"] * 5
    assert run(fw, read("/p/a.py"), pre("Write", {"file_path": "/p/a.py", "content": "x"}), bash("git status")) == ["pass"] * 3
    fw.close()
    assert (path.read_bytes() if path.is_file() else None) == content  # kept, so someone can look at it


def test_unreadable_state_denies_even_when_the_policy_says_ask(tmp_path):
    path = tmp_path / "state.db"
    path.write_bytes(b"junk")
    fw = ClaudeTeamFirewall({**TRACK, "decision": "ask"}, path)
    assert run(fw, read(ENV), fetch()) == ["pass", "deny"]


def test_a_failed_save_denies_egress_until_it_works_again(boot, monkeypatch):
    fw = boot()
    run(fw, spawn("t1"), start("a1"))
    save = StateStore.save

    def fail(self, rows):
        raise StoreError("disk full")
    monkeypatch.setattr(StateStore, "save", fail)
    verdict = fw.handle(fetch())
    assert verdict.decision == "deny" and "cannot save" in verdict.reason
    run(fw, read(ENV, "a1"), pre("Write", {"file_path": NOTES, "content": "x"}, "a1"))

    monkeypatch.setattr(StateStore, "save", save)
    assert fw.handle(fetch()).decision == "pass"  # main itself is clean
    fw = boot()                                   # and nothing from the bad period was lost
    assert run(fw, fetch("a1"), read(NOTES, session="other"), fetch(session="other")) == ["deny", "pass", "deny"]


def test_a_failed_write_changes_nothing_on_disk(tmp_path):
    store = StateStore(tmp_path / "state.db")
    with pytest.raises(StoreError):
        store.save({("agents", "[1]"): "a", ("nonsense", "[2]"): "b"})
    store.save({("agents", '["k"]'): encode(TeamAgent("k"))})
    store.close()
    store = StateStore(tmp_path / "state.db")
    assert store.load("agents") == {("k",): TeamAgent("k")}
    store.close()


def test_state_file_has_one_owner(tmp_path):
    first = StateStore(tmp_path / "state.db")
    with pytest.raises(StoreBusy):
        StateStore(tmp_path / "state.db")
    first.close()
    StateStore(tmp_path / "state.db").close()


@pytest.mark.parametrize("table,value", [
    ("agents", TeamAgent("k", "t", {"b", "a"}, ["w"], {"p"}, True, {"n"}, {"l"})),
    ("spawns", PendingSpawn("c", None, "n", {"a"}, {"l"})),
    ("calls", OpenCall("k", "Read", ["ü.txt"], None, True)),
])
def test_rows_are_read_back_exactly(table, value):
    assert decode(table, encode(value)) == value


def test_concurrent_events_are_all_saved(boot):
    fw = boot()
    events = [(spawn(f"t{i}"), start(f"a{i}"), read(ENV, f"a{i}")) for i in range(12)]
    threads = [threading.Thread(target=run, args=(fw, *e)) for e in events]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    fw = boot()
    assert all(fw.handle(fetch(f"a{i}")).decision == "deny" for i in range(12))


def test_without_a_state_file_nothing_is_written(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert run(ClaudeTeamFirewall(TRACK), read(ENV), fetch()) == ["pass", "deny"]
    assert list(tmp_path.iterdir()) == []
