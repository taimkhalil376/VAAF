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

Details: [System Architecture](docs/architecture.md) · [Threat Model](docs/threat_model.md)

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

# Connecting to Claude Code (log-only)
VAAF can receive Claude Code's hook events over HTTP and log them, without blocking anything yet. This shows which agent and which helper did what.

```bash
python -m pip install -e ".[server]"
export VAAF_HOOK_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m examples.claude_code.serve
```

Copy `examples/claude_code/settings.json` to `.claude/settings.json` in a **test project with fake secrets only**, and start Claude Code from a shell where `VAAF_HOOK_TOKEN` is set. Each event becomes one line in `vaaf_hook_events.jsonl`.

The log keeps the session, agent id and type, tool, target (file path, URL or command), outcome, and the id of any helper an agent started. It drops file contents, tool output, prompts and helpers' final messages. Bash commands are kept, truncated to 500 characters.

The endpoint always answers with an empty `204`, so Claude Code continues with its normal permission flow. If VAAF is not running, tool calls go ahead.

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
- State is in memory, in one process.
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