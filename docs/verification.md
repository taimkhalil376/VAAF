# What is verified about the team firewall

`verification/model_check.py` searches for attacks on `ClaudeTeamFirewall`: any order of events in which an agent that knows a secret is allowed to send it out.

```bash
python -m verification.model_check                 # about a minute on 12 cores
python -m verification.model_check messages-all spawning-all   # the slow scopes
```

## How it works

Two things run side by side:

- **The real firewall.** The checker sends hook events to the actual `ClaudeTeamFirewall` class, not to a copy of its rules.
- **A model of the world.** It records who *actually* knows the secret: agents that read it, were told it, or received a report containing it. The firewall never sees this.

From each state, the checker tries every event that could come next, until no new state appears. The state space is finite, so the result covers event sequences **of any length** within a scope. The search is breadth first, so a violation is reported as a shortest attack.

## Properties

| Property | Meaning |
|---|---|
| Confidentiality | A running agent that knows the secret is denied egress. |
| Stickiness | An agent that was denied egress is never allowed it again. |
| No false alarms | While nobody has read a secret, nothing is denied. |
| Isolation | A session that never touched shared data is not denied. |

## Scopes

Each scope is a complete search over one set of channels between agents.

| Scope | Agents | What the agents can do besides reading the secret |
|---|---|---|
| `spawning` | main + 3 helpers | Start helpers, foreground or background, nested, with or without a type |
| `spawn-kinds` | main + 2 | As above, plus other helper types and helpers started by a skill |
| `files` | main + 2 + another session | Write and read a shared file |
| `tasks` | main + 2 | Write and read the shared task list |
| `transcripts` | main + 2 | Read each other's output files |
| `messages` | main + 2 | Message each other, including waking finished helpers |
| `names` | main + 1 + another session | Message by name, message another session, share a file |
| `other-session` | main + 1 + another session | Messages, files and transcripts combined |
| `messages-all` (slow) | main + 2 | Messages by id or name, where one helper's name is another's type |
| `spawning-all` (slow) | main + 3 | Every kind of start |

Reads happen in two steps, approval and execution, with any other event possible in between.

## What it found

The first run found an attack in all six scopes that existed then, although every test passed:

1. **Omitted helper type.** A sensitive helper starts another helper without giving a type, while the main agent has a typed call in flight. The new helper was linked to the wrong parent and got no label.
2. **Read race.** A read is approved, a sensitive agent then writes the file, and then the read runs. The reader got no label.
3. **Task list.** Secrets written to the shared task list were not tracked.
4. **Transcripts.** Any agent could read a sensitive helper's output file.
5. **Name confusion.** A message to a helper named like another helper's type labelled the wrong helper.
6. **Other sessions.** A sensitive agent could message a session that VAAF does not control, possibly on another machine.

All are fixed.

## How the checker itself is tested

`tests/test_verification.py` breaks the firewall in 14 ways, one rule at a time, and requires the checker to report the expected violation in all 17 mutant and scope combinations. Without this, "no attack found" could just mean that the checker is blind.

## What it does not show

This is an exhaustive check of bounded scopes, not a proof for every team. It relies on these assumptions:

- **Team size.** At most three helpers, one secret, one shared file, and one unfinished read per agent. Larger teams are not covered.
- **Channels are mostly checked separately.** An attack that needs a combination not listed above would be missed.
- **Recognising secrets.** The checker assumes that the firewall recognises a secret file and a shared path when it sees one. Path matching and shell parsing are covered by ordinary tests and have known gaps (see the README).
- **What counts as egress.** Sending is represented by `WebFetch`. Whether everything on the policy's allowed lists is really harmless is a separate question. For example, `git status` can run a program named in `.git/config`.
- **Hook delivery.** Every event arrives, and Claude Code waits for `PostToolUse` and `SubagentStop` before the result reaches an agent. Only `PreToolUse` and `UserPromptSubmit` are configured to block when VAAF fails.
- **The model matches Claude Code.** Helper types, output file names, event order and message recipients were compared with Claude Code 2.1.354, but its behaviour can change. The task list tools were disabled in that build, so they were not compared.
- **One VAAF process that is not restarted**, handling one event at a time.

The older `FirewallService` (properties P1–P7 in the [threat model](threat_model.md)) is not covered yet.
