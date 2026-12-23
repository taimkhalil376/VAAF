"""Tests for the model checker (verification/model_check.py).

The full check runs with `python -m verification.model_check`. Here: small scopes
that finish quickly, and mutation tests. Each mutant is the real firewall with one
rule broken; the checker must find an attack. That is the evidence that "no attack
found" means something.
"""

import pytest

from src.VAAF import claude_firewall
from src.VAAF.claude_firewall import MAIN, ClaudeTeamFirewall
from src.VAAF.models import SENSITIVE
from verification.model_check import (
    CONFUSING,
    PLAIN,
    SKILL,
    SPECIAL,
    UNTYPED,
    Scope,
    check,
)

FILES = Scope(helpers=1, files=True, other_session=True)
TASKS = Scope(helpers=1, tasks=True)
TRANSCRIPTS = Scope(helpers=1, transcripts=True)
MESSAGES = Scope(helpers=1, messages=True, spawns=(CONFUSING,), other_session=True)
CONFIDENTIALITY = "confidentiality"
SPAWNING = Scope(helpers=2, spawns=(PLAIN, UNTYPED))
APPROVED = Scope(helpers=1, files=True, approved_reads=True)
FORKS = Scope(helpers=1, files=True, other_session=True, forks=True)


@pytest.mark.parametrize("scope", [FILES, TASKS, TRANSCRIPTS, MESSAGES, SPAWNING, APPROVED, FORKS],
                         ids=["files", "tasks", "transcripts", "messages", "spawning", "approved-reads", "forks"])
def test_no_attack_exists_in_small_teams(scope):
    result = check(scope)
    assert result.violation is None
    assert result.states > 50  # it did explore something


@pytest.mark.parametrize("scope", [SPAWNING, Scope(helpers=0, files=True, other_session=True)],
                         ids=["spawning", "files only"])
def test_checking_each_agent_alone_leaks(scope):
    """The baseline the project compares against. The attack must need a second agent."""
    result = check(scope, stop_early=True, per_agent=True)
    assert result.violation.prop.startswith(CONFIDENTIALITY)
    assert len({step.split()[0] for step in result.violation.trace}) > 1
    assert check(scope).violation is None


def test_over_blocking_is_counted_and_explained():
    result = check(SPAWNING)
    assert 0 < result.overblocked < result.innocent
    assert "does not know the secret" in result.example.prop
    assert any("finds the secret" in step for step in result.example.trace)


def test_a_firewall_that_blocks_more_is_counted_as_worse():
    """Labels the whole session as soon as one agent is sensitive: safe, but blunt."""
    class Blunt(ClaudeTeamFirewall):
        def _add(self, agent, label, why):
            super()._add(agent, label, why)
            for other in self._agents.values():
                other.labels.add(label)
                other.why.append(why)

        def _ensure(self, session, key, agent_type):
            agent = super()._ensure(session, key, agent_type)
            for other in list(self._agents.values()):
                self._copy_labels(other, agent, "same session")
            return agent

    blunt, normal = check(SPAWNING, Blunt), check(SPAWNING)
    assert blunt.violation is None
    assert blunt.overblocked / blunt.innocent > normal.overblocked / normal.innocent


# ---------------------------------------------------------------- mutants

def without_flow(reason):
    """The firewall, but labels no longer move for this reason."""
    class Mutant(ClaudeTeamFirewall):
        def _copy_labels(self, source, target, why):
            if why != reason:
                super()._copy_labels(source, target, why)
    return Mutant


class NoRecheckAfterRead(ClaudeTeamFirewall):
    def _post_tool(self, session, agent, payload, failed):
        if payload["tool_name"] in (*claude_firewall.SPAWN_TOOLS, "Grep"):
            return super()._post_tool(session, agent, payload, failed)
        return claude_firewall.PASS


class IgnoresSearchResults(ClaudeTeamFirewall):
    def _post_tool(self, session, agent, payload, failed):
        if payload["tool_name"] != "Grep":
            return super()._post_tool(session, agent, payload, failed)
        return claude_firewall.PASS


class ForgetsFiles(ClaudeTeamFirewall):
    def _pre_tool(self, session, agent, payload):
        verdict = super()._pre_tool(session, agent, payload)
        self._file_labels.clear()
        return verdict


class OmittedTypeIsIgnored(ClaudeTeamFirewall):
    """The original bug: a call without a type was not considered a possible parent."""

    def _link_new_helper(self, session, child):
        pending = self._pending.get(session, {})
        typed = {k: p for k, p in pending.items() if p.subagent_type == child.agent_type}
        self._pending[session] = typed or pending
        super()._link_new_helper(session, child)
        self._pending[session] = pending


class SkillsAreNotTracked(ClaudeTeamFirewall):
    def _pre_tool(self, session, agent, payload):
        verdict = super()._pre_tool(session, agent, payload)
        if payload["tool_name"] == "Skill":
            self._pending[session].pop(payload["tool_use_id"], None)
        return verdict

    def _link_new_helper(self, session, child):
        super()._link_new_helper(session, child)
        if not self._pending.get(session):
            child.parents = {f"{session}:{MAIN}"}
            child.labels = set(self._agents[f"{session}:{MAIN}"].labels)


class MessagesStrangers(ClaudeTeamFirewall):
    def _send_message(self, session, sender, tool_input):
        super()._send_message(session, sender, tool_input)
        return True


class AnswersOnlyTheParent(ClaudeTeamFirewall):
    def _report_back(self, child):
        child.listeners.clear()
        super()._report_back(child)


class LosesEarlyMessages(ClaudeTeamFirewall):
    def _take_over(self, spawn, child):
        pass


class ForgetsWhenHelperStops(ClaudeTeamFirewall):
    def _report_back(self, child):
        super()._report_back(child)
        child.labels.clear()


class Paranoid(ClaudeTeamFirewall):
    def _link_new_helper(self, session, child):
        super()._link_new_helper(session, child)
        self._add(child, SENSITIVE, "exists")


class LeaksLabelsAcrossSessions(ClaudeTeamFirewall):
    def _ensure(self, session, key, agent_type):
        agent = super()._ensure(session, key, agent_type)
        for other in self._agents.values():
            self._copy_labels(other, agent, "exists")
        return agent


@pytest.mark.parametrize("mutant,scope,expected", [
    (without_flow("inherited from parent"), SPAWNING, CONFIDENTIALITY),
    (without_flow("received a helper's report"), SPAWNING, CONFIDENTIALITY),
    (without_flow("received a message from a sensitive agent"), MESSAGES, CONFIDENTIALITY),
    (without_flow("read a sensitive agent's transcript"), TRANSCRIPTS, CONFIDENTIALITY),
    (without_flow("is a copy of an agent that has seen a secret"), FORKS, CONFIDENTIALITY),
    (NoRecheckAfterRead, FILES, CONFIDENTIALITY),
    (NoRecheckAfterRead, TASKS, CONFIDENTIALITY),
    (NoRecheckAfterRead, TRANSCRIPTS, CONFIDENTIALITY),
    (NoRecheckAfterRead, APPROVED, CONFIDENTIALITY),
    (IgnoresSearchResults, SPAWNING, CONFIDENTIALITY),
    (ForgetsFiles, FILES, CONFIDENTIALITY),
    (ForgetsFiles, TASKS, CONFIDENTIALITY),
    (OmittedTypeIsIgnored, SPAWNING, CONFIDENTIALITY),
    (SkillsAreNotTracked, Scope(helpers=2, spawns=(PLAIN, SKILL)), CONFIDENTIALITY),
    (MessagesStrangers, MESSAGES, CONFIDENTIALITY),
    (LosesEarlyMessages, Scope(helpers=2, messages=True, spawns=(CONFUSING,)), CONFIDENTIALITY),
    (AnswersOnlyTheParent, Scope(helpers=2, messages=True, spawns=(SPECIAL,)), CONFIDENTIALITY),
    (ForgetsWhenHelperStops, SPAWNING, "stickiness"),
    (Paranoid, SPAWNING, "no false alarms"),
    (LeaksLabelsAcrossSessions, FILES, "isolation"),
], ids=lambda v: getattr(v, "__name__", None))
def test_checker_finds_the_attack_on_a_broken_firewall(mutant, scope, expected):
    violation = check(scope, mutant, stop_early=True).violation
    assert violation is not None, "the checker missed a broken rule"
    assert violation.prop.startswith(expected)
