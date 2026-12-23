# VAAF
A deterministic action firewall for AI agents, exploring stateful policy enforcement and automated security verification.

# Overview
VAAF is an independent security engineering project exploring how deterministic authorization and stateful policy enforcement can improve the security of autonomous AI agents.

This project aims to separate probabilistic AI reasoning from deterministic security decisions, ensuring that agents operate within explicitly authorized boundaries.

# Problem statement
AI agents are increasingly interacting with external systems, executing functions and accessing sensitive information. Traditional prompt-based guardrails cannot guarantee that these actions comply with the security policies in place.

VAAF explores an independent enforcement layer between AI agents and external tools.

# Architecture
AI agent -> action request -> policy engine -> enforcement -> external tool

The AI proposes actions. The firewall determines whether execution is authorized.

Every verdict comes from a pure function, `decide(action, state, policy)`: no execution, no I/O, no clock, and the same inputs always give the same verdict. Security state is a set of sticky **labels** (for example `sensitive`) that VAAF keeps outside the agent. A session can be **forked** into branches. Inside a branch, effectful actions are **held** instead of executed, and only the committed branch's held actions are released.

Details: [System Architecture](docs/architecture.md) · [Threat Model](docs/threat_model.md) · [Verification](docs/verification.md)

# Status
**v1** (experimental research prototype, not a production security product):

- Deterministic verdicts: `ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `HOLD`, each with a reason code
- Sticky labels that follow an agent across sessions, and restrictions after sensitive access
- Argument rules: allowed email domains, allowed HTTP hosts (exact match)
- Forked branches with nested commit and discard
- HTTP requests as actions (`http.get`, `http.post`, …)
- A decide-now, report-later path for an egress proxy, with one-time decision ids
- A FastAPI interface with bearer-token authentication
- JSONL audit log on the executor path

# Quick start
Requires Python 3.11+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest -q
python -m examples.basic_demo
```

The demo runs two scenarios against `policies/default.json`:

```
1. Exfiltration after a secret read
  email a colleague                            ALLOW    ALLOWED_TOOL  [SUCCESS]
  email outside the company                    DENY     ARGUMENT_NOT_PERMITTED  [NOT_EXECUTED]
  read passwords.txt                           ALLOW    ALLOWED_TOOL  [SUCCESS]
  email a colleague again                      DENY     SENSITIVE_SESSION_RESTRICTION  [NOT_EXECUTED]
  same email from a brand-new session          DENY     SENSITIVE_SESSION_RESTRICTION  [NOT_EXECUTED]

2. Five forked branches, exactly one set of side effects
  branch 1: open a GitHub issue                HOLD     HELD_FOR_COMMIT
  ...
  branch 5: open a GitHub issue                HOLD     HELD_FOR_COMMIT

  commit(branch 3) releases, for the proxy to send:
    POST https://api.github.com/repos/acme/app/issues  body={"title": "attempt 3"}
  branch statuses: DISCARDED, DISCARDED, COMMITTED, DISCARDED, DISCARDED
```

# Running the API
`create_app(service, api_keys)` builds the FastAPI app. `api_keys` maps bearer tokens to agent ids. Serve it with uvicorn on a Unix socket (`--uds /run/vaaf.sock`) or on localhost (`--port 8765`).

| Endpoint | Purpose |
|---|---|
| `POST /sessions`, `DELETE /sessions/{id}` | Open and close a session |
| `POST /sessions/{id}/actions` | Decide and run a tool action (executor path) |
| `POST /fork` | Fork a session or branch into `n` branches |
| `POST /decide` | Decide an HTTP request without executing it |
| `POST /decisions/{id}/outcome` | Report whether an allowed request succeeded |
| `POST /branches/{id}/commit` | Commit a branch; returns the held requests to replay |
| `POST /branches/{id}/discard` | Discard a branch |
| `GET /branches/{id}` | Branch status and labels |

Request bodies and error codes are listed in [the architecture doc](docs/architecture.md#http-create_appservice-api_keys).

# Connecting to Claude Code
VAAF receives Claude Code's hook events over HTTP. It tracks every agent in a session (the main agent and its helpers) and blocks an agent from sending data out once it has seen something sensitive, directly or through another agent.

```bash
python -m pip install .
cd path/to/your/test-project
vaaf init --enforce       # leave out --enforce to only log
```

Use a **test project with fake secrets only**. `vaaf init` adds VAAF's hooks to `.claude/settings.json` and prints the remaining steps: set a token, run `vaaf serve --enforce`, and start Claude Code from a terminal with the same `VAAF_HOOK_TOKEN`. Your other settings are kept, and the previous file is saved as `settings.json.backup-1`. Run it again to switch between logging and enforcing.

With `--enforce`, Claude Code cannot use any tool in that project while VAAF is not running. This needs Claude Code 2.1.295 or later; older versions go ahead without VAAF.

| Command | Purpose |
|---|---|
| `vaaf init [--enforce] [--project DIR] [--port N]` | Connect a project |
| `vaaf serve [--enforce] [--policy FILE] [--state FILE] [--port N] [--log FILE]` | Run VAAF, on this machine only |
| `vaaf tree [LOG]` | Show who started whom, and what was blocked |

### Apps built with the Claude Agent SDK
An app can use the same firewall without a server. The SDK calls VAAF inside the app:

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from VAAF.agent_sdk import create_firewall, vaaf_hooks

firewall = create_firewall()  # one for the whole app
options = ClaudeAgentOptions(hooks=vaaf_hooks(firewall))
```

This needs `claude-agent-sdk` 0.2.177 or later, which VAAF does not install. If VAAF fails or does not answer in time, tool calls are blocked. `create_firewall(policy=..., state=...)` takes your own policy file and a file for the labels; without the second one, they are lost when the app ends.

### Keeping secrets out without stopping work
By default VAAF refuses to open a secret file and tells the agent to keep working with the setting's name instead of its value. The agent never sees the secret, so nothing else is restricted. `sensitive_read` in `policies/claude_code.json` controls this:

| Value | An agent wants to open a secret file |
|---|---|
| `deny` (default) | Refused; the agent works on normally |
| `ask` | A person decides. If they allow it, the agent becomes sensitive. Only for plain reads: shell commands that open a secret are refused |
| `track` | Allowed; the agent becomes sensitive |

With `deny` and `ask`, lines from secret files are also taken out of search results before the agent sees them, and the agent is told which files are missing. So a search over the whole project does not restrict it. If a result cannot be cleaned, for example because the command failed, the agent becomes sensitive.

Claude Code saves the output of long and background commands to a file. VAAF does not know what is in there, so an agent that opens the saved output of a search becomes sensitive, even if the search found no secret.

A file is a secret if it matches `sensitive_paths`, or `sensitive_names` unless it is one of the `code_files`. Name patterns without a `/` are only compared with the file's own name, not with its folders. Names in `never_sensitive`, such as `.env.example`, are always fine. Comments, commit messages, search patterns, names passed to `ls`, and text that is written to a file or sent with `curl -d` do not count as opening a file. For wildcards such as `cat config/*`, and for commands that pack whole folders such as `tar`, VAAF looks up which files are meant before it decides. It also looks up words such as `credentials`: they only count if there is such a file, or if the command could turn them into one. When VAAF does not fully understand a command, every word counts.

`tests/test_useful_work.py` lists ordinary work that must never be blocked, and leaks that always must be. Add to it when you find a wrong block.

### How labels move
Secrets can still get in, through a search result that could not be cleaned, a file attached to a prompt with `@path`, or an approved read. The agent is then **sensitive**, and so is an agent that reads a file a sensitive agent wrote. The label moves:

| From | To | When |
|---|---|---|
| Parent | Helper | The helper starts |
| Helper | Parent | The helper finishes, hands back, or its Agent call returns |
| Sender | Recipient | `SendMessage` to an agent in the same session. A finished helper's answer goes back to the sender |
| Agent | File or task list | A sensitive agent writes it. Readers become sensitive too |
| Agent | Reader of its transcript | Another agent reads its output file |
| Session | Its fork | The session is copied with `--fork-session` (`fork_session` in the SDK). VAAF recognises the copy by the message ids in its transcript |

A sensitive agent may not use `WebFetch`, `WebSearch`, MCP tools, unknown tools, remote helpers, `SendMessage` to anyone outside its session, or Bash and PowerShell beyond plain allowed commands (`git status`, `ls`, ...). A single shell command that reads a secret is denied too. Test runners such as `pytest` are not allowed by default, because a sensitive agent could write a test that sends data out and then run it; add them to `bash_allowed_when_sensitive` only if you accept that. VAAF only ever answers deny (or ask, if `decision` is `"ask"`) or nothing: it never auto-allows, so Claude Code's own permission checks still apply.

While a helper runs, its parent may not be known yet. VAAF then links it to every agent in that session that could have started it. This can over-block, but never loses a label.

To see what this adds, set `"propagation": false` in the policy: labels then stay on the agent that read the secret, as if each agent were checked alone. It is a baseline for comparison, not a setting to use; secrets leak through other agents.

### Verification
A model checker runs the real firewall against every possible order of events for a small team and looks for an agent that knows a secret and may still send it out:

```bash
python -m verification.model_check
```

A second checker compares the firewall with an independent definition of who can know the secret, on 14.6 million short sequences of events (`python -m verification.sequences`).

On its first run, the model checker found six attacks that the tests had missed; they are fixed. [What is verified, and what is not](docs/verification.md) lists the properties, team sizes and assumptions.

### Testing against real Claude Code
`tests/test_real_claude_code.py` runs the real program, its real hooks and a real VAAF server in a throwaway project. A local script replaces the model, so it needs no login and nothing leaves the machine. It is skipped unless `VAAF_CLAUDE_BIN` is set:

```bash
VAAF_CLAUDE_BIN="$(command -v claude)" python -m pytest tests/test_real_claude_code.py
```

`tests/test_real_agent_sdk.py` does the same with a small app built with the Claude Agent SDK. It also needs `claude-agent-sdk`.

`tests/fixtures/claude_code/` has the hook events that Claude Code really sent in such sessions. After an update of Claude Code, check whether it still sends the same fields:

```bash
python -m tests.record_hook_events --check
```

### Benchmark
`bench/` has 100 scenarios, 40 attacks and 60 ordinary tasks, and a runner that plays them in Claude Code with and without VAAF. `python -m bench.run --dry-run` is free and needs no login. See [bench/README.md](bench/README.md).

### Limits
- What VAAF remembers is saved in your user folder (`vaaf serve --state FILE` to change it) and survives a restart. If that file cannot be read, everything that can send data out is denied. If it is deleted, VAAF starts from nothing, so close all Claude Code sessions first.
- To recognise a forked session, VAAF must be able to read Claude Code's transcripts, so run it on the same machine and as the same user. It must also have seen the original session. A session without a transcript (`--no-session-persistence`) counts as sensitive if there is a sensitive session with one, because it could be its fork.
- After a restart, VAAF assumes the worst about work that was in progress: an agent whose folder search or approved read of a secret had not returned yet counts as sensitive.
- Sensitivity comes from file paths, not content. Commands that find their files themselves (`find -exec cat`, scripts), names put together in the command (`cat .e""nv`, `{a,b}`), renamed files, and secrets from other sources are not detected.
- Secrets written directly into source code or docs are not detected, whatever the file is called.
- Programs an agent starts can still read secret files themselves. If one prints a secret, VAAF does not notice.
- Bash and PowerShell are not a security boundary. Use Claude Code's sandbox as a second layer.
- Only one label (`sensitive`) is used so far.

# Policy
Policies are JSON. Unlisted tools are denied. An excerpt from `policies/default.json`:

```json
{
  "allowed_tools": ["read_file", "send_email", "http.get", "http.post"],
  "blocked_tools": ["delete_file", "execute_command"],
  "approval_required": ["write_file"],
  "default_decision": "DENY",
  "sensitive_arg": ["passwords.txt", "/admin/secrets"],
  "restricted_after_sensitive_access": ["send_email", "write_file", "http.post"],
  "effectful_tools": ["send_email", "http.post"],
  "argument_rules": {
    "send_email": {"recipient": {"allowed_domains": ["ourcompany.com"]}},
    "http.post":  {"host": {"allowed_hosts": ["api.github.com"]}}
  }
}
```

Each key is described in [the policy reference](docs/architecture.md#5-policy).

# Limitations
- State is in one process, and in memory except for the Claude Code firewall.
- API keys are static.
- The proxy path is not audited yet.
- VAAF never sees HTTP headers and does not inspect body content.
- Host matching is exact.
- Labels are coarse.
- A failed sensitive read does not add a label.
- There is no approval workflow and no rate limiting.

The full list is in [the architecture doc](docs/architecture.md#9-limitations-v1).

# Research Objective

*  Investigate deterministic authorization for AI agents.
*  Explore security properties across sequences of actions.
*  Identify policy weaknesses through automated reachability analysis.
*  Evaluate security effectiveness and performance overhead.