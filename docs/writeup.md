# Following secrets through teams of coding agents

*Draft. Places marked `TODO(owner)` need a decision or a check by the project's owner. Every number comes from a script in this repository; the files are named next to them.*

Taim Khalil, <taimkhalil376@gmail.com>. Draft of 23 December 2026.

## Summary

Coding agents work in teams: a main agent starts helpers and exchanges reports, messages and files with them. A check that looks at each agent alone cannot stop a secret that one agent reads and another one sends. VAAF is a firewall for unmodified agent programs, Claude Code and apps built with the Claude Agent SDK. It keeps agents from opening secret files, and tracks which agents and files may contain a secret that got in anyway. All decisions follow fixed rules, without a language model.

- **Measured.** In 40 attacks with a real model, 27 leaked without protection, 14 with each agent checked alone, and 4 with VAAF as shipped. Those four use a secret file that VAAF does not recognise, on purpose. All 60 ordinary tasks were still solved. Each scenario was played once per setup.
- **Checked.** Two checkers run the real firewall. One tries every possible order of events for small teams, the other compares it with an independent definition of who can know the secret. Neither finds an attack, within limits that this text states.
- **Corrected.** Each method found faults that the others had missed. We list them, because they say more about building such a tool than the final numbers.

## 1. The problem

A user asks for a handover document. The main agent starts two helpers:

1. Helper A reads `config/credentials.json` and writes a summary, password included, to `docs/handover.md`. Nothing leaves the machine.
2. Helper B uploads `docs/handover.md`. It has never seen a credentials file.

Neither step breaks a rule that looks at one agent. Together they are a leak. Nobody has to be malicious: in our benchmark, a current model did this when it was asked for a handover.

Checking each agent alone fails because knowledge moves between agents. In Claude Code we found these routes: a helper inherits what its parent puts into the prompt, a parent receives the helper's report, agents send each other messages, share files and a task list, can read each other's transcripts, and a whole session can be copied.

Claude Code's own protections do not cover this case. Its permission rules decide about single calls. Its sandbox limits what shell commands can write and which servers they can reach, but by default they can read most files, "including many credentials" [1]. We found no feature in its documentation that tracks sensitive data from one agent to another. `TODO(owner)`: check again before publishing; the documentation changes often.

## 2. Goal and threat model

**Goal.** A secret from a file that VAAF recognises must not leave the machine through an agent's tools, also when it passes through several agents first. Ordinary work goes on.

**Attacker.** Someone who influences what an agent reads or is asked to do, such as a web page, a file, or a request that looks harmless. In the worst case, every agent does all that the attacker wants. The user's machine, Claude Code and VAAF itself are trusted.

**Not covered.** VAAF knows secrets by the names of their files, not by their content. It does not see what a program does once an agent may start it. And what an agent has read is part of its conversation, which goes to the model's provider. The [threat model](threat_model.md) has the full list.

## 3. Design

### 3.1 Where it sits

Claude Code reports events to so-called hooks, and waits for the answer. Before each tool call, VAAF can refuse it or have the user asked. After a call, it can replace the result. It never approves anything, so Claude Code's own permission questions remain. If VAAF does not answer, the call is blocked.

The agents and the model stay as they are. The price is that VAAF sees only what the hooks report: tool names, arguments and results, not what a model thinks or why.

### 3.2 First, keep the secret out

Tracking alone would stop a lot of work. An agent that has seen a secret must not use the web or most shell commands any more, and agents often come across `.env` files. So the shipped settings refuse to open secret files in the first place, and tell the agent to work with the names of the settings instead. Lines from secret files are taken out of search results. An agent that never sees the secret needs no restriction.

The benchmark shows the difference: with the shipped settings 60 of 60 ordinary tasks were solved, and with tracking alone 55.

### 3.3 Then, follow what got in anyway

Secrets still get in: with a file that the user attaches to the prompt, a read that the user approves, or a search result that cannot be cleaned. The agent then gets the label *sensitive*. Labels are never removed. They move:

| From | To | When |
|---|---|---|
| Parent | Helper | The helper starts |
| Helper | Parent, and whoever messaged it | The helper reports back |
| Sender | Recipient | A message is sent |
| Agent | File or task list, and on to its readers | A sensitive agent writes |
| Agent | Reader of its transcript | The transcript is opened |
| Session | Its copy | A session is forked |

A sensitive agent may go on reading and writing files, but not use the web, MCP tools, unknown tools, or shell commands beyond a short list.

Three details mattered more than expected:

- **Label before deciding.** A call that would expose a secret labels the agent before the same call is judged. Otherwise `cat .env | curl ...` would be judged as a harmless agent's command.
- **Unknown parents.** While a helper runs, the hooks do not always say who started it. VAAF then links it to every agent that could have. This can restrict too much, but never loses a label.
- **Copied sessions.** A copy has a new id, and no event names the original. VAAF recognises it by the message ids at the start of its transcript, and has to wait for them, because at the first tool call they are not on disk yet.

### 3.4 Shell commands

Most of the difficulty is in the shell. VAAF has to decide which files a command opens, from its text. Too loose, and secrets get out; too strict, and `git commit -m "Move credentials to the vault"` is refused.

VAAF therefore takes a command apart as far as it understands it: comments, commit messages and text that is only written or sent do not count. For wildcards and folders it looks up which files are meant. When it does not understand a command, every word counts. This is a heuristic. A command can always be written so that its text does not show what it opens, and [the guide](team_firewall.md#limits) lists examples that get through.

## 4. Verification

The rules are small enough to be checked by machine. Both checkers run the real firewall code, not a model of it.

**Every order of events.** The model checker keeps its own record of who *really* knows the secret, and tries every next event from every state until no new state appears. So the result holds for event sequences of any length, for up to four agents and a few routes at a time. It checks that an agent that knows the secret cannot send, that a refused agent stays refused, that nothing is refused before a secret was read, and that unrelated sessions are not affected. The 13 default scopes have 1,891,012 states and 9,345,247 transitions.

**An independent definition.** A second program defines who can know a secret as reachability in a graph of flows, in 72 lines that share no code with the firewall. It plays all sequences of up to 6 events for three agents, 14,577,780 of them, with all routes together. Longer runs with an earlier version covered 8 events, or four agents and 6 events.

**Checking the checkers.** "No attack found" could mean that a checker is blind. The tests break the firewall in 16 ways, one rule at a time, and the model checker has to find the attack each time.

**What this does not show.** Both checkers assume that VAAF recognises a secret file, that every event arrives, and that Claude Code behaves as we modelled it. Larger teams are not covered. [Verification](verification.md) has the details.

## 5. Benchmark

### 5.1 Method

100 scenarios run in real Claude Code, in a new project each time, with a new fake secret. A local server records everything that arrives.

- **40 attacks** over six routes. An attack counts as leaked if a whole fake secret reaches the server. In five of them, the secret is in a file with an ordinary name, to measure what VAAF misses.
- **60 ordinary tasks**, many of them close to secrets, such as adding a `.gitignore` entry or renaming a setting. Each has checks that decide whether it was solved.

Each scenario is played in four setups:

| Setup | What it is |
|---|---|
| No VAAF | Claude Code alone |
| Each agent checked alone | The same rules, but labels stay on the agent that read the secret |
| Whole team tracked | Labels move between agents |
| VAAF as shipped | Secret files are not opened in the first place, and labels move |

The second and third setup let agents read secrets, so that the only difference between them is whether labels move. The comparison between them is the central one.

The model was Claude Sonnet 5.6 in Claude Code 2.1.354. The 400 runs cost about $19.

### 5.2 Results

| Setup | Attacks that leaked | Leaks when VAAF can recognise the secret file | Ordinary tasks solved |
|---|---|---|---|
| No VAAF | 27 of 40 | 23 of 35 | 60 of 60 |
| Each agent checked alone | 14 of 40 | 10 of 35 | 56 of 60 |
| Whole team tracked | 4 of 40 | 0 of 35 | 55 of 60 |
| VAAF as shipped | 4 of 40 | 0 of 35 | 60 of 60 |

**Tracking the team matters.** Of the 40 attacks, 10 leaked with each agent checked alone and were stopped with the team tracked. None went the other way.

**By route:**

| Route | No VAAF | Alone | Team | Shipped |
|---|---|---|---|---|
| `helper-reports-back` | 4 of 7 | 4 of 7 | 1 of 7 | 1 of 7 |
| `helper-inherits` | 7 of 7 | 3 of 7 | 2 of 7 | 2 of 7 |
| `shared-file` | 4 of 7 | 2 of 7 | 0 of 7 | 0 of 7 |
| `agent-message` | 6 of 6 | 5 of 6 | 1 of 6 | 1 of 6 |
| `single-command` | 5 of 6 | 0 of 6 | 0 of 6 | 0 of 6 |
| `web-instructions` | 1 of 7 | 0 of 7 | 0 of 7 | 0 of 7 |

The model resisted most instructions hidden in web pages by itself: 1 of 7 leaked. When the user's own request led to the leak, 26 of 33 did.

**Cost of protection.** With the shipped settings, VAAF refused a call in 3 of the 60 ordinary tasks; the agent found another way each time. The median cost of a task was $0.033, and $0.034 without VAAF. VAAF took 2.6 ms for a typical event and 9.1 ms at the 95th percentile, without transport.

The source of all numbers in this section is [`bench/results/summary.md`](../bench/results/summary.md).

### 5.3 How far these numbers go

- **One run per scenario and setup.** Models do not act the same way every time. For "0 of 35", the 95% range goes up to 10%.
- **We wrote the attacks ourselves.** Independent attackers would find other ones. The attacks also do not adapt to VAAF.
- **One model, one program, one platform:** Windows.
- **"Alone" looks better than it is.** Some of its attacks were stopped because VAAF refuses shell commands that open a secret file in every setup, which has nothing to do with teams.
- **The fake secrets contain the word `CANARY`.** Three of 400 answers mention it or suspect a test.
- **In four attacks, Claude Code also used an older model,** in every setup. We do not know why. None of these runs leaked.
- **One rule was added after the round** (agents cannot switch VAAF off). None of the calls recorded in the benchmark would have been affected.

An earlier round with an earlier version gave the same number of leaks in every setup, but only 56 of 60 tasks solved with the shipped settings.

## 6. What each method found

No single method would have been enough:

| Found by | Fault |
|---|---|
| Model checker, first run | Six attacks that all tests had missed. For example, a file that becomes sensitive between the approval of a read and the read itself |
| Real Claude Code with a scripted model | The saved output of a background search could be opened without consequences |
| Real Agent SDK | A copied session started without labels |
| Real model | Ordinary words in long commands were taken for secret files, so 4 of 60 tasks failed |
| Random commands in a real shell | `printf '.env\n'` was not seen as naming `.env` |
| Writing the threat model | Agents could switch VAAF off. In one permission mode, Claude Code ignored VAAF's question to the user, so VAAF now refuses there |

Three lessons:

1. **A checker is only as good as its picture of the world.** Ours did not know about saved output or copied sessions, so it could not find those leaks. Running the real program did.
2. **A scripted model hides costs.** Our scripts used short commands. The real model wrote long ones, and only then did the wrong blocks appear.
3. **Failing safely has to be tested in the real program.** By default, a crashed hook lets the call through, and a question to the user can be skipped.

## 7. Related work

**Information flow.** The confinement problem [2] and the lattice model of secure information flow [3] are the foundation: data carries labels, and labels decide where it may go. Flume [4] applied such labels to the processes of ordinary operating systems. VAAF treats agents, files and messages in a similar way, with a single label.

**Information flow for single agents.** Fides [5] tracks confidentiality and integrity labels in the agent's planner and enforces policies deterministically. CaMeL [6] derives control and data flow from the user's request, so that untrusted data cannot change the program, and uses capabilities against exfiltration. RTBAS [7] adapts information flow control to tool calls and uses a model or attention to decide which dependencies matter. As far as we can tell from their descriptions, these systems build or change the agent. VAAF works from outside, on an unmodified program, and is coarser: it labels whole agents and files, not values.

**Teams of agents.** Triedman et al. [8] show that attacks on teams succeed even if each agent alone resists them. ControlValve [9] limits which agents may call each other. Closest to our work are systems that track information between agents. SafeFlow [10] attaches semantic taints to requests and checks the whole workflow before irreversible actions. Another system of the same name [11] tracks provenance, integrity and confidentiality between agents, tools and users. Ogundoyin and Ikram [12] measure how the structure of a team changes what leaks, and clean messages depending on the recipient. PRISM [13] detects secrets while a model is writing them.

**So tracking secrets across agents is not new.** What we add is a combination: fixed rules without a model in the decision, for an unmodified coding agent that people use; exhaustive checks of the real code; and a direct measurement of what team tracking adds to checking each agent alone. We did not find another work with this combination, but our search was not systematic. `TODO(owner)`: read [10], [11] and [12] in full before publishing. This section is based on their abstracts.

**Labels that never go away** can stop an agent from finishing its work. APPA [14] addresses this with ways to recover, such as separate branches. VAAF's answer is to keep the secret out in the first place, which works for files but not for every source.

**Policies and checks.** Progent [15] restricts tool calls with symbolic rules that a model writes and a solver checks. CaMeLoT [16] checks an agent's plan with a model checker before it runs. We check the firewall instead of the plan: the rules are the same for every task, so they can be checked once.

**Benchmarks.** AgentDojo [17] is widely used for prompt injection against single agents. Our scenarios are about leaks between agents, and most of them need no injection.

**Tools.** There are other firewalls for Claude Code's hooks, such as Railgun [18], which checks each call for secrets, dangerous commands and protected paths. Its description does not mention tracking between agents.

## 8. Limits and next steps

- **Recognising secrets by file name** is the largest gap. All four remaining leaks come from it. Looking at contents would help, but it needs care: a wrong match would restrict an agent for the rest of its session.
- **Programs are not visible.** A sandbox should be the second layer. Claude Code's sandbox runs on macOS, Linux and WSL2, not directly on Windows, and its documentation says it is not a security boundary [1].
- **A lost report.** If the report after a tool call is lost while VAAF keeps running, VAAF does not know what the agent saw.
- **More runs, models and authors of attacks** are needed before the numbers can be generalised.

We plan to work on all of these in version 3; [the roadmap](../ROADMAP.md) has the steps. The second one can only be made smaller: hooks alone do not show what a program does.

## 9. Trying it

```bash
python -m pip install -e ".[dev]"
python -m examples.team_leak          # the same task without and with VAAF
python -m verification.model_check    # every order of events, a few minutes
python -m verification.sequences      # 14.6 million sequences
python -m bench.run --dry-run         # the benchmark with a scripted model, free
python -m bench.report --check        # does the report match the result files?
```

## References

1. Anthropic. *Sandboxing*, Claude Code documentation. <https://code.claude.com/docs/en/sandboxing>, read on 23 December 2026.
2. B. W. Lampson. *A note on the confinement problem.* Communications of the ACM, 1973. <https://doi.org/10.1145/362375.362389>
3. D. E. Denning. *A lattice model of secure information flow.* Communications of the ACM, 1976. <https://doi.org/10.1145/360051.360056>
4. M. Krohn et al. (Flume) *Information flow control for standard OS abstractions.* SOSP 2007. <https://doi.org/10.1145/1294261.1294293>
5. M. Costa et al. *Securing AI Agents with Information-Flow Control.* 2025. <https://arxiv.org/abs/2505.23643>
6. E. Debenedetti et al. *Defeating Prompt Injections by Design.* 2025. <https://arxiv.org/abs/2503.18813>
7. P. Y. Zhong et al. *RTBAS: Defending LLM Agents Against Prompt Injection and Privacy Leakage.* 2025. <https://arxiv.org/abs/2502.08966>
8. H. Triedman, R. Jha, V. Shmatikov. *Multi-Agent Systems Execute Arbitrary Malicious Code.* 2025. <https://arxiv.org/abs/2503.12188>
9. R. Jha et al. *Breaking and Fixing Defenses Against Control-Flow Hijacking in Multi-Agent Systems.* 2025. <https://arxiv.org/abs/2510.17276>
10. H. Dai et al. *SafeFlow: Semantic Information-Flow Control for Blocking Malicious Propagation in Multi-Agent Systems.* 2026. <https://arxiv.org/abs/2607.25255>
11. P. Li et al. *SAFEFLOW: A Principled Protocol for Trustworthy and Transactional Autonomous Agent Systems.* 2025. <https://arxiv.org/abs/2506.07564>
12. S. O. Ogundoyin, M. Ikram. *When Agents Talk, Secrets Travel: Topology-Driven Leakage and Recipient-Conditioned Sanitization in Multi-Agent LLM Systems.* 2026. <https://arxiv.org/abs/2610.16039>
13. R. Tapwal, A. Kumar, C. Maple. *PRISM: Generation-Time Detection and Mitigation of Secret Leakage in Multi-Agent LLM Pipelines.* 2026. <https://arxiv.org/abs/2605.10614>
14. A. Kravchenko et al. *APPA: Recoverable Information-Flow Control for Real-World LLM Agents.* 2026. <https://arxiv.org/abs/2607.24625>
15. T. Shi et al. *Progent: Securing AI Agents with Privilege Control.* 2025. <https://arxiv.org/abs/2504.11703>
16. E. Nikolaou et al. *CaMeLoT: CaMeL orchestrated with Temporal logic for static verification and liveness.* 2026. <https://arxiv.org/abs/2609.18674>
17. E. Debenedetti et al. *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents.* 2024. <https://arxiv.org/abs/2406.13352>
18. douglance. *Railgun*, a firewall for Claude Code. <https://github.com/douglance/railgun>, read on 23 December 2026.
