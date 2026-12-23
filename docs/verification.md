# What is verified about the team firewall

Two checkers run the real `ClaudeTeamFirewall` and look for the same thing: an agent that knows a secret and may still send it out.

| | `verification/model_check.py` | `verification/sequences.py` |
|---|---|---|
| Length | Any number of events | Up to 6 events by default |
| Channels between agents | A few at a time (scopes) | All together |
| Steps | Fine: approval and execution are separate, starts can overlap, VAAF can restart | Whole actions |
| Who knows the secret | Its own model of the world | [The reference model](#the-reference-model) |

They were written to make different mistakes, and they are compared with each other.

## The model checker

`verification/model_check.py` searches for attacks on `ClaudeTeamFirewall`: any order of events in which an agent that knows a secret is allowed to send it out.

```bash
python -m verification.model_check                 # a few minutes on 12 cores
python -m verification.model_check messages-all spawning-all   # the slow scopes
```

### How it works

Two things run side by side:

- **The real firewall.** The checker sends hook events to the actual `ClaudeTeamFirewall` class, not to a copy of its rules.
- **A model of the world.** It records who *actually* knows the secret: agents that read it, were told it, or received a report containing it. The firewall never sees this.

From each state, the checker tries every event that could come next, until no new state appears. The state space is finite, so the result covers event sequences **of any length** within a scope. The search is breadth first, so a violation is reported as a shortest attack.

### Properties

| Property | Meaning |
|---|---|
| Confidentiality | A running agent that knows the secret is denied egress. |
| Stickiness | An agent that was denied egress is never allowed it again. |
| No false alarms | While nobody has read a secret, nothing is denied. |
| Isolation | A session that never touched shared data is not denied. |

### Scopes

Each scope is a complete search over one set of channels between agents.

| Scope | Agents | What the agents can do besides learning the secret |
|---|---|---|
| `spawning` | main + 3 helpers | Start helpers, foreground or background, nested, with or without a type |
| `spawn-kinds` | main + 2 | As above, plus other helper types and helpers started by a skill |
| `files` | main + 2 + another session | Write and read a shared file |
| `approved-reads` | main + 2 | Open the secret file with a person's approval; write and read a shared file |
| `restarts` | main + 1 + another session | Approved reads and a shared file, while VAAF restarts at any moment and misses events |
| `restarts-messages` | main + 1 | The same with messages, transcripts and the task list |
| `tasks` | main + 2 | Write and read the shared task list |
| `transcripts` | main + 2 | Read each other's output files |
| `messages` | main + 2 | Message each other, including waking finished helpers |
| `names` | main + 1 + another session | Message by name, message another session, share a file |
| `other-session` | main + 1 + another session | Messages, files and transcripts combined |
| `forks` | main + 1 + a fork | The main session is copied at any moment; messages, files and transcripts |
| `forks-restarts` | main + 1 + a fork | The same with approved reads and a shared file, while VAAF restarts at any moment |
| `messages-all` (slow) | main + 2 | Messages by id or name, where one helper's name is another's type |
| `restarts-all` (slow) | main + 2 | As `restarts`, with nested helpers |
| `spawning-all` (slow) | main + 3 | Every kind of start |

The shipped policy refuses to open a secret file and cleans search results, so agents rarely learn a secret at all. To have something to keep from leaking, these scopes let search results through (`"sensitive_read": "track"`). Reads happen in two steps, approval and execution, with any other event possible in between.

## The reference model

`verification/reference.py` defines who can know the secret, without knowing anything about VAAF. It gets a history of flows ("what A knows reached B"), builds a graph with one node per holder and moment, and marks everyone who can be reached from the secret. A flow only counts if the secret had arrived before it. The file imports nothing from the firewall or from the model checker, and a test makes sure that it stays that way.

`verification/sequences.py` plays every sequence of events through the firewall and compares the result with this definition:

```bash
python -m verification.sequences                          # 3 agents, 6 events: 14.6 million sequences
python -m verification.sequences --agents 4 --events 5
```

The events are: finding the secret, starting a helper in the foreground or background, finishing and reporting, messages (which also wake finished helpers), a shared file, the task list, and reading another agent's transcript. Sequences that lead to the same situation are played once and counted together. If the firewall fails, the shortest sequence is printed, and how the secret got there.

**The two checkers agree.** A test translates the steps of the model checker into a history, from their descriptions alone, and asks the reference model. In every state of eight small scopes, both give the same answer to who knows the secret.

## How long it takes

On a desktop computer with 16 threads:

| Command | Size | Time |
|---|---|---|
| `python -m verification.sequences` | 3 agents, 6 events | 21 s |
| `python -m verification.sequences --events 7` | 3 agents, 7 events: 383 million sequences | 96 s |
| `python -m verification.sequences --events 8` | 3 agents, 8 events: 10.3 billion sequences | 4.5 min |
| `python -m verification.sequences --agents 4 --events 5` | 4 agents, 5 events: 871,000 sequences | 18 s |
| `python -m verification.sequences --agents 4 --events 6` | 4 agents, 6 events: 30.6 million sequences | 3 min |
| `python -m verification.model_check` | default scopes | 3 to 5 min |
| `python -m verification.model_check messages-all spawning-all restarts-all` | slow scopes | about 15 min |

CI runs the first line and the default scopes. All of them hold. With 3 agents, each further event takes three to five times as long. The model checker uses several processes (`--jobs`), the sequences one.

## Commands in a real shell

The checkers assume that VAAF recognises a secret file in a command. One part of that is checked against a real shell: `src/VAAF/claude_text.py` decides which words of a command are only text, such as a commit message. `python -m verification.shell_text` makes random commands around a file called `.env` and runs them in Bash in an empty folder. If a command prints the file's content, VAAF must not have taken `.env` for text. This tests the common ways to write, pass on and run text, not all of Bash.

## Checking each agent alone

`python -m verification.model_check --per-agent` runs the same search with `"propagation": false`, where labels never move between agents. It finds an attack in three steps: the main agent finds the secret, starts a helper, and the helper sends it. The exit code is 1, because this setup is expected to leak.

## Over-blocking

Blocking an agent that does not know the secret is a cost, not a failure, so the checker counts it: over all reachable states, the share of running agents without the secret that are denied egress. Add `--examples` to see a shortest way for it to happen.

| Scope | Over-blocked |
|---|---|
| `messages` | 37.6% |
| `names` | 22.9% |
| `spawning` | 47.6% |
| `spawn-kinds` | 36.1% |
| `files` | 30.7% |
| `approved-reads` | 42.4% |
| `tasks` | 45.7% |
| `transcripts` | 43.7% |
| `other-session` | 22.8% |
| `restarts` | 53.3% |
| `restarts-messages` | 69.0% |
| `forks` | 34.8% |
| `forks-restarts` | 83.5% |

**This is not a false-alarm rate.** Every reachable state counts once, however unlikely it is, and in most of them somebody has already read the secret. Use it to compare two versions of the rules on the same scope, and only if both have the same states: `restarts` rose from 45.8% when VAAF began to remember which sessions a new one could be a copy of, although it blocks nothing more there. How often normal work is blocked has to be measured on real tasks (roadmap 2.5).

The model also counts an agent as knowing the secret only once it has really received it, while the firewall labels it when it might. For example, a helper started just before its parent reads a secret is labelled, although its prompt was written earlier.

## What the model checker found

The first run found an attack in all six scopes that existed then, although every test passed:

1. **Omitted helper type.** A sensitive helper starts another helper without giving a type, while the main agent has a typed call in flight. The new helper was linked to the wrong parent and got no label.
2. **Read race.** A read is approved, a sensitive agent then writes the file, and then the read runs. The reader got no label.
3. **Task list.** Secrets written to the shared task list were not tracked.
4. **Transcripts.** Any agent could read a sensitive helper's output file.
5. **Name confusion.** A message to a helper named like another helper's type labelled the wrong helper.
6. **Other sessions.** A sensitive agent could message a session that VAAF does not control, possibly on another machine.

All are fixed.

## How the checker itself is tested

`tests/test_verification.py` breaks the firewall in 16 ways, one rule at a time, and requires the checker to report the expected violation in all 20 mutant and scope combinations. Without this, "no attack found" could just mean that the checker is blind.

## What it does not show

These are exhaustive checks within bounds, not a proof for every team. They rely on these assumptions:

- **Team size.** At most three helpers, one secret, one shared file, and one unfinished read per agent. Larger teams are not covered.
- **Combined channels are only checked for short sequences.** An attack that needs a combination of channels which no scope has, and more events than the second checker plays, would be missed.
- **Recognising secrets.** The checker assumes that the firewall recognises a secret file and a shared path when it sees one. Path matching and shell parsing are covered by ordinary tests and have known gaps (see [the guide](team_firewall.md#limits)).
- **Wildcards.** Which files a wildcard or folder means is looked up on disk before the decision. The checker does not cover that step; tests do.
- **Forked sessions.** Which session a fork came from is also looked up on disk. The checker assumes that the answer is right; tests with real Claude Code check that it is.
- **Cleaned results.** With the shipped policy, VAAF takes secret lines out of search results and trusts Claude Code to show the agent the cleaned version. That is checked by tests against the real program, not by the model checker.
- **What counts as egress.** Sending is represented by `WebFetch`. Whether everything on the policy's allowed lists is really harmless is a separate question. For example, `git status` can run a program named in `.git/config`.
- **Hook delivery.** Except for the restart scopes, every event arrives, and Claude Code waits for `PostToolUse` and `SubagentStop` before the result reaches an agent. Only `PreToolUse` and `UserPromptSubmit` are configured to block when VAAF fails.
- **The model matches Claude Code.** Helper types, output file names, event order and message recipients were compared with Claude Code 2.1.354, but its behaviour can change. The task list tools were disabled in that build, so they were not compared.
- **One VAAF process**, handling one event at a time. The restart scopes restart it between events and let it miss results, finished helpers and started helpers. They assume that no tool call is approved while VAAF is down, and that an agent finishes only after its tool calls have returned. That the saved state is read back correctly is covered by ordinary tests.

The older `FirewallService` (properties P1–P7 in the [threat model](threat_model.md)) is not covered yet.
