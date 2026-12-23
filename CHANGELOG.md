# Changes

## 2.0.0 (not released yet)

New: **the team firewall**, for Claude Code and apps built with the Claude Agent SDK. It keeps agents from opening secret files, and follows a secret that got in anyway from agent to agent.

- `vaaf init`, `vaaf serve` and `vaaf tree` connect a Claude Code project, run the firewall, and show what happened.
- `VAAF.agent_sdk` does the same inside an app, without a server.
- Labels move through helpers, messages, files, the task list, transcripts and copied sessions. They are saved on disk and survive a restart.
- The shipped settings refuse to open secret files, and take their lines out of search results, so agents can go on working.
- Agents cannot switch VAAF off without the user.
- If VAAF does not answer, Claude Code blocks tool calls.

Evidence, in the repository but not in the package:

- Two checkers that try every order of events for small teams.
- A leak benchmark with 100 scenarios, and results with a real model.
- A demo of a leak without and with VAAF.

The action firewall from 1.0.0 (`FirewallService`, `create_app`) works as before. `uvicorn` is now installed with the package, because `vaaf serve` needs it.

Known gaps are listed in the [guide](docs/team_firewall.md#limits). This is a research prototype, not a production security product.

## 1.0.0 (14 December 2026)

The action firewall: allow and deny rules for the actions of an agent, sticky labels, forked sessions with held actions, and a REST API.
