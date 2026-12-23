# VAAF
**A firewall for teams of AI agents.** It keeps secrets from leaving your machine, also when one agent reads the secret and another one would send it. For Claude Code and apps built with the Claude Agent SDK.

VAAF (Verifiable Agent Action Firewall) makes every decision with fixed rules. No AI model is involved, so the same events and the same policy always give the same answer, and the rules can be checked by machine.

> A research prototype, not a production security product. Try it with fake secrets only.

## The problem
Coding agents work in teams: a main agent starts helpers, and they exchange reports, messages and files. A check that looks at each agent alone misses this:

1. Helper A reads a password and writes it into `notes.md`. Nothing leaves the machine.
2. Helper B uploads `notes.md`. It has never seen a secret file.

Both steps look harmless. Together they are a leak. VAAF follows the secret from agent to agent and refuses step 2.

See it happen, in less than a minute and without Claude Code:

```bash
python -m pip install -e .
python -m examples.team_leak        # the same task without and with VAAF
```

## Results
100 scenarios (40 attacks, 60 ordinary tasks) in real Claude Code with Claude Sonnet 5.6, each played once per setup:

| Setup | Attacks that leaked | Leaks when VAAF can recognise the secret file | Ordinary tasks solved |
|---|---|---|---|
| No VAAF | 27 of 40 | 23 of 35 | 60 of 60 |
| Each agent checked alone | 14 of 40 | 10 of 35 | 56 of 60 |
| Whole team tracked | 4 of 40 | 0 of 35 | 55 of 60 |
| **VAAF as shipped** | **4 of 40** | **0 of 35** | **60 of 60** |

- On the same attacks, tracking the team stopped 10 that leaked with each agent checked alone. The opposite did not happen.
- **VAAF knows secrets by the names of their files.** In five attacks the secret is in a file with an ordinary name, on purpose. Four of them leaked in every setup.
- One round is a small sample: for "0 of 35", the true rate could be up to 10% (95% range). The model also refuses some attacks by itself.

[The full report](bench/results/summary.md) · [How to read it, and what happened during the round](bench/results/README.md) · [How the benchmark works](bench/README.md)

## How it works
Claude Code asks VAAF before every tool call. VAAF does two things:

**1. It keeps secrets out.** An agent that wants to open `.env` is refused and told to work with the setting's name instead. Lines from secret files are taken out of search results. The agent never sees the secret, so it can go on working without restrictions.

**2. It follows the secrets that get in anyway**, for example with a file that you attach to a prompt. That agent is now *sensitive*: it can go on working on your files, but not send anything out. The label moves wherever the secret could go, and is never removed:

```mermaid
flowchart LR
    S[(Secret file)] -->|read, search result,<br>attached to a prompt| A
    A([Agent]) -->|starts it| H([Helper])
    H -->|report| A
    A -->|message| T([Teammate])
    A -->|writes| F[/File or task list/]
    F -->|read by| T
    A -->|session is copied| K([Fork])
    T -.->|refused| W{{Web, MCP, shell}}
    H -.->|refused| W
    A -.->|refused| W
    K -.->|refused| W
```

VAAF only ever refuses or stays silent. It never approves anything, so Claude Code's own permission questions still appear. If VAAF is not running, no tool call goes through.

[The guide](docs/team_firewall.md) has all rules, settings and known gaps.

## Quick start
You need Python 3.11 and Claude Code 2.1.295 or later. VAAF is not on PyPI yet, so install it from a copy of this repository:

```bash
python -m pip install .
cd path/to/your/test-project
vaaf init --enforce
```

`vaaf init` adds VAAF's hooks to the project's `.claude/settings.json`, keeps your other settings, and prints the remaining steps: set a token, run `vaaf serve --enforce`, and start Claude Code from a terminal with the same token. Leave out `--enforce` to log only.

Then ask Claude Code to read `.env`, and look at what happened:

```bash
vaaf tree       # who started whom, and what was blocked
```

### In an app with the Claude Agent SDK
No server needed; the SDK calls VAAF inside your app:

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from VAAF.agent_sdk import create_firewall, vaaf_hooks

firewall = create_firewall()  # one for the whole app
options = ClaudeAgentOptions(hooks=vaaf_hooks(firewall))
```

This needs `claude-agent-sdk` 0.2.177 or later. [More about it](docs/team_firewall.md#apps-built-with-the-claude-agent-sdk)

## How it is verified
- **Two checkers search for attacks.** One runs the real firewall through every possible order of events for small teams. The other plays 14.6 million short sequences and compares the firewall with an independent definition of who can know the secret. Neither finds an attack. They have limits: [what is verified, and what is not](docs/verification.md).
- **Tests with the real programs.** Real Claude Code, or a real SDK app, runs with a scripted model that always goes along with the attack.
- **Rules are broken on purpose** to see whether the tests notice.

```bash
python -m pip install -e ".[dev]"
python -m pytest -q                       # the tests
python -m verification.model_check        # every order of events, a few minutes
python -m verification.sequences          # 14.6 million sequences
python -m bench.run --dry-run             # the benchmark with a scripted model: free, no login
```

## What it does not do
- **It does not look into files.** A secret in a file with an ordinary name, in source code, or printed by a program is not noticed.
- **It is not a sandbox.** A shell command can hide what it does, and a program that an agent starts can read and send files itself. Use Claude Code's sandbox as a second layer (macOS, Linux and WSL2).
- **It only protects sessions that it sees**: projects with its hooks, on the same machine.

[All known gaps](docs/team_firewall.md#limits) · [Threat model](docs/threat_model.md)

## Also in this repository
VAAF began as a general firewall for agent actions behind a REST API: allow and deny rules, sticky labels, and forked sessions in which only the chosen branch's actions are carried out. It still works and shares the idea of labels, but it is separate from the team firewall, and the results above are not about it. Try `python -m examples.basic_demo`, or read [the architecture](docs/architecture.md#the-action-firewall).

| | |
|---|---|
| [docs/team_firewall.md](docs/team_firewall.md) | Guide to the team firewall: setup, rules, policy, limits |
| [docs/architecture.md](docs/architecture.md) | How both firewalls are built |
| [docs/threat_model.md](docs/threat_model.md) | What is protected against whom |
| [docs/verification.md](docs/verification.md) | What the checkers show |
| [docs/writeup.md](docs/writeup.md) | Draft of a paper: design, results, what each method found, related work |
| [bench/](bench/README.md) | The leak benchmark |
| [examples/team_leak/](examples/team_leak/README.md) | The demo, also live in Claude Code |
| [ROADMAP.md](ROADMAP.md) | What is done and what is next |

License: [Apache 2.0](LICENSE)
