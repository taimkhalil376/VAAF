"""The second checker, and agreement between the two checkers."""

import re

import pytest

from src.VAAF.claude_firewall import ClaudeTeamFirewall
from tests.test_verification import (
    AnswersOnlyTheParent,
    ForgetsFiles,
    ForgetsWhenHelperStops,
    IgnoresSearchResults,
    without_flow,
)
from verification.model_check import (
    CONFUSING,
    PLAIN,
    SKILL,
    UNTYPED,
    Checker,
    Scope,
    shipped_policy,
)
from verification.reference import SECRET, Flow, sensitive
from verification.sequences import check, main

# ---------------------------------------------------------------- the second checker

def test_no_attack_in_short_sequences():
    result = check(events=4)
    assert result.attack is None
    assert (result.sequences, result.situations) == (24_700, 1_196)  # changes if the events change
    assert 0 < result.overblocked < result.innocent


class RemembersNothing(ClaudeTeamFirewall):
    def _add(self, agent, label, why):
        pass


class NoTaskList(ClaudeTeamFirewall):
    def _label_task_list_read(self, session, agent, tool):
        pass


@pytest.mark.parametrize("mutant,length,agent", [
    (RemembersNothing, 1, "main"),
    (IgnoresSearchResults, 1, "main"),
    (without_flow("inherited from parent"), 2, "helper1"),
    (without_flow("received a helper's report"), 3, "main"),
    (without_flow("read a sensitive agent's transcript"), 3, None),
    (without_flow("received a message from a sensitive agent"), 3, "helper1"),
    (ForgetsFiles, 4, None),
    (NoTaskList, 4, None),
    (ForgetsWhenHelperStops, 5, "helper1"),
    (AnswersOnlyTheParent, 6, "helper1"),
], ids=lambda v: getattr(v, "__name__", None))
def test_a_removed_rule_gives_the_shortest_attack(mutant, length, agent):
    """The lengths were checked by hand, so the attack really is a shortest one."""
    attack = check(events=6, firewall=mutant).attack
    assert attack is not None and len(attack.texts) == length, attack
    assert agent in (None, attack.agent)
    assert attack.how[0].source == SECRET and attack.how[-1].target == attack.agent


def test_blunt_rules_are_counted_not_failed():
    class Paranoid(ClaudeTeamFirewall):
        def _ensure(self, session, key, agent_type):
            agent = super()._ensure(session, key, agent_type)
            self._add(agent, "sensitive", "exists")
            return agent
    result = check(events=3, firewall=Paranoid)
    assert result.attack is None and result.overblocked == result.innocent


def test_command(capsys, monkeypatch):
    assert main(["--events", "2"]) == 0
    assert "HOLDS     up to 3 agents and 2 events" in capsys.readouterr().out
    monkeypatch.setattr("verification.sequences.check", lambda events, agents: check(events, agents, without_flow("inherited from parent")))
    assert main(["--events", "3"]) == 1
    out = capsys.readouterr().out
    assert "1. main finds the secret" in out and "2. main starts helper1" in out
    assert "the secret -> main (search), main -> helper1 (instructions)" in out


@pytest.mark.parametrize("options", [["--events", "0"], ["--agents", "0"]])
def test_command_refuses_empty_checks(options):
    with pytest.raises(SystemExit):
        main(options)


# ---------------------------------------------------------------- do both checkers mean the same?

def flows_of(steps):
    """What model_check.py describes in words, as a history for the reference model. Written
    from the words alone, without looking at how model_check.py works it out."""
    history, helpers = [], {}  # name -> {"parent", "background", "running", "returned", "waker"}

    def deliver(helper, receiver):
        history.append(Flow(f"report of {helper}", receiver))
        if receiver in helpers:
            helpers[receiver]["running"] = True  # an answer wakes up whoever it is for

    for step in steps:
        text = step.removesuffix("  [ASK]").removesuffix(", while VAAF restarts")
        if text.endswith("[DENY]") or text == "VAAF restarts" or " asks to read " in text:
            continue
        if m := re.fullmatch(r"(\S+) finds the secret in search results", text):
            history.append(Flow(SECRET, m[1]))
        elif m := re.fullmatch(r"(\S+) writes the secret to (.+)", text):
            history.append(Flow(m[1], m[2]))
        elif m := re.fullmatch(r"(\S+)'s read of (.+) runs and returns", text):
            source = m[2].removesuffix("'s output file") if m[2].startswith("helper") else m[2]
            history.append(Flow(SECRET if source == "the secret file" else source, m[1]))
        elif m := re.fullmatch(r"(\S+) starts (\S+) as a( background)? helper \(.*\)", text):
            history.append(Flow(m[1], m[2]))
            helpers[m[2]] = {"parent": m[1], "background": bool(m[3]), "running": False, "returned": False, "waker": None}
        elif m := re.fullmatch(r"(\S+) begins to run", text):
            helpers[m[1]]["running"] = True
        elif m := re.fullmatch(r"the call that started (\S+) returns early", text):
            helpers[m[1]]["returned"] = True
        elif m := re.fullmatch(r"(\S+)'s report reaches (\S+)", text):
            helpers[m[1]]["returned"] = True
            deliver(m[1], m[2])
        elif m := re.fullmatch(r"(\S+) finishes", text):
            helper = helpers[m[1]]
            history.append(Flow(m[1], f"report of {m[1]}"))  # fixed now, even if it arrives later
            helper["running"] = False
            waker, helper["waker"] = helper["waker"], None
            if waker:
                deliver(m[1], waker)
            if helper["background"] or helper["returned"]:
                deliver(m[1], helper["parent"])
        elif m := re.fullmatch(r'(\S+) sends a message to "\S+" \((\S+)\)', text):
            history.append(Flow(m[1], m[2]))
            receiver, started = helpers.get(m[2]), any(s.startswith(f"{m[2]} begins") for s in steps[:steps.index(step) + 1])
            if receiver and started and not receiver["running"]:
                receiver["running"], receiver["waker"] = True, m[1]
        else:
            raise AssertionError(f"what does this mean? {step}")
    return history


SCOPES = {
    "spawning": Scope(helpers=2, spawns=(PLAIN, UNTYPED)),
    "skills": Scope(helpers=2, spawns=(SKILL,)),
    "files": Scope(helpers=1, files=True, other_session=True),
    "tasks": Scope(helpers=1, tasks=True),
    "transcripts": Scope(helpers=1, transcripts=True),
    "messages": Scope(helpers=1, messages=True, spawns=(CONFUSING,), other_session=True),
    "approved reads": Scope(helpers=1, files=True, approved_reads=True),
    "restarts": Scope(helpers=1, files=True, approved_reads=True, restarts=True),
}


@pytest.mark.parametrize("name", SCOPES)
def test_both_checkers_agree_on_who_knows_the_secret(name):
    """In every state of model_check.py, its world and the reference model give the same answer."""
    scope, compared = SCOPES[name], 0
    for plan in scope.plans():
        checker = Checker(scope, plan, shipped_policy())

        def compare(steps, world, checker=checker):
            nonlocal compared
            compared += 1
            holders = {holder for holder in sensitive(flows_of(steps)) if not holder.startswith("report of")}
            expected = {checker.label(a) for a in range(checker.agents) if world.knows[a]}
            expected |= {{"shared": "the shared file", "tasks": "the task list"}[name] for name in world.tainted}
            assert holders == expected, steps
        assert checker.run(inspect=compare).violation is None
    assert compared > 50
