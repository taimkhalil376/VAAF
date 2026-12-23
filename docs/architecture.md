# VAAF: System Architecture

VAAF (Verifiable Agent Action Firewall) decides with fixed rules whether AI agents may carry out an action. It keeps its security state, sticky **labels**, outside the agents. This repository has two firewalls that share this idea:

| | For | State |
|---|---|---|
| [The team firewall](#the-team-firewall) | Teams of agents in Claude Code, or in apps built with the Claude Agent SDK | Labels of agents and files, saved on disk |
| [The action firewall](#the-action-firewall) | Any agent that sends its actions to VAAF through Python, a REST API or an egress proxy | Labels of agents, sessions and branches, in memory |

They run separately: `vaaf serve` answers the hooks of Claude Code, and denies every action that is sent to the action firewall's endpoints.

## The team firewall

What it decides, and how to use it, is described in [the guide](team_firewall.md). This section is about how it is built.

### The path of an event

Claude Code reports what its agents do as *hook events*. It waits for the answer before it goes on.

```mermaid
sequenceDiagram
    participant A as Agent
    participant C as Claude Code
    participant V as VAAF
    A->>C: wants to use a tool
    C->>V: PreToolUse
    Note over V: 1. look up files and forks on disk<br>2. refuse to open a secret<br>3. label the agent if the call exposes one<br>4. judge the call with that label<br>5. pass labels on, save them
    V-->>C: nothing, or "deny" with a reason
    C->>C: own permission check, run the tool
    C->>V: PostToolUse with the result
    Note over V: take secret lines out of search results,<br>label the agent if something else got through
    V-->>C: nothing, or the cleaned result
    C-->>A: result
```

`UserPromptSubmit` shows which files are attached to a prompt, `SubagentStart` and `SubagentStop` show when a helper starts and reports back.

### Components

```mermaid
flowchart LR
    CC[Claude Code] -->|HTTP, token| API[api.py]
    SDK[App with the Agent SDK] -->|function call| AD[agent_sdk.py]
    API --> EV[claude_events.py]
    AD --> EV
    EV --> LK[claude_files.py<br>claude_forks.py]
    EV --> FW[claude_firewall.py]
    EV --> LOG[claude_hooks.py] --> JL[(Event log)]
    LK -.->|reads| DISK[(Project files,<br>transcripts)]
    FW --> PO[claude_policy.py<br>claude_text.py<br>claude_setup.py]
    FW --> ST[claude_state.py] --> DB[(Saved labels)]
```

| Component | Responsibility |
|---|---|
| `claude_events.py` | What happens with an event, however it arrived: look up, decide, log. |
| `claude_files.py` | Which files a command means by a wildcard or folder, and which of its words are not files. |
| `claude_forks.py` | Whether a session is a copy of a sensitive one, from the message ids in Claude Code's transcripts. |
| `claude_firewall.py` | The rules: who is sensitive, how labels move, what is refused. |
| `claude_policy.py` | Pure functions: which files and commands count as sensitive, which tools can send data out. |
| `claude_text.py` | Which parts of a shell command are only text. |
| `claude_setup.py` | Which calls could switch VAAF off. |
| `claude_state.py` | Saves the state in an SQLite file. |
| `claude_hooks.py` | The event log. It never decides anything. |
| `agent_tree.py` | Draws the log as a tree of agents (`vaaf tree`). |
| `api.py`, `cli.py`, `claude_settings.py` | The HTTP endpoint `/hooks/claude`, the `vaaf` command, and the hooks in Claude Code's settings. |
| `agent_sdk.py` | Hands the events of the Claude Agent SDK over. |

### Design rules

- **Decisions are deterministic.** No model, randomness, clock or network. What has to be looked up on disk is looked up before the decision and added to the event. The same event, policy and state then give the same answer.
- **Label before deciding.** A call that would expose a secret labels the agent before the same call is judged. So one command that reads and sends a secret is refused too.
- **Labels are never removed.**
- **Never allow.** The answer is a refusal, a question to the user, or nothing. Claude Code's own permission checks still run.
- **One event at a time.** A lock keeps events of parallel agents apart.

### When something fails

| What fails | What happens |
|---|---|
| VAAF is not running, crashes, or takes too long before a tool call | Claude Code blocks the call (`onFailure: "block"`, in the SDK `on_failure`) |
| The saved state cannot be read or written | Everything that can send data out is refused |
| VAAF restarts while tools are running | Agents that may have learned a secret meanwhile count as sensitive |
| The state file is used by another VAAF | `vaaf serve` does not start |
| The event log cannot be written | The decision stays the same |
| The report after a tool call is lost | **Not noticed while VAAF keeps running.** The agent sees the original result |

### How it is tested

Two checkers and their limits are described in [Verification](verification.md), the benchmark in [bench/](../bench/README.md), and the tests with real Claude Code in [the guide](team_firewall.md#testing-against-real-claude-code).

## The action firewall

The first part of the project, called v1 below. The benchmark and the checkers do not cover it.

### 1. Overview

The action firewall is an experimental, deterministic, model-independent policy layer that decides whether actions proposed by AI agents may run. It separates probabilistic agent reasoning from deterministic authorization.

It can be used in two ways:

- **As an executor**, for local tools: VAAF decides, runs the tool through its registry and records the outcome (`submit_action`, `submit_branch_action`).
- **As a decision service**, for an egress proxy: VAAF only decides. The proxy forwards allowed requests itself and reports the outcome back (`decide_request`, `report_outcome`, and the `/decide` HTTP endpoint). This is the path used for HTTP traffic.

It also supports **forked execution**: a session can be forked into branches that evolve independently, and only the committed branch's labels and held side effects survive.

The trust model is described in the [threat model](threat_model.md).

### 2. Components

```mermaid
flowchart TD
    subgraph Callers
        AG[Agent runtime / SDK]
        PX[Egress proxy]
    end
    AG -->|Bearer token| API
    PX -->|Bearer token| API
    subgraph VAAF[Trusted VAAF process]
        API[api.py: FastAPI app] --> S[service.py: FirewallService]
        S --> SM[session_manager.py]
        SM <--> SS[(Sessions + agent labels)]
        S <--> BR[(Branches, held actions, pending decisions)]
        S --> F[firewall.py: decide / record_outcome / process_action]
        F --> V[validator.py]
        F --> PE[policy_engine.py]
        F --> X[executor.py: mock tools]
        F --> AU[audit.py]
        AU --> J[(JSONL audit file)]
    end
    P[policies/*.json] --> S
```

| Component | Responsibility |
|---|---|
| `api.py` | HTTP interface, bearer-token authentication, mapping of VAAF exceptions to HTTP status codes. |
| `service.py` | Orchestration under a single lock: sessions, branches, held actions, pending decisions, label propagation. |
| `session_manager.py` | Session lifecycle, ownership checks, per-agent label store. |
| `firewall.py` | `decide()` (pure verdict), `record_outcome()` (labels from outcomes), `process_action()` (decide, execute, record, audit). |
| `policy_engine.py` | Tool-level decisions, label restrictions, sensitivity classification, argument rules (`allowed_domains`, `allowed_hosts`). |
| `validator.py` | Policy schema, action structure and tool-argument validation. |
| `hosts.py` | `is_plain_host()`: one definition of a valid bare hostname. |
| `executor.py` | Tool registry: mock tools for demos; HTTP tools registered for argument checking only (never executed). |
| `models.py` | Data types, enums, `http_action()` builder. |
| `schemas.py` | Pydantic request and response models (strict, extra fields rejected). |
| `audit.py` | Audit event construction and JSONL append logging. |
| `exception.py` | `VAAFError` and its subclasses. |

### 3. Decision pipeline

`decide(action, state, policy, *, in_branch=False)` is the core. It is pure: no execution, no I/O, no clock and no changes to state, policy or action. The same inputs always produce the same verdict.

```mermaid
flowchart TD
    A[Action] --> B{Well-formed?}
    B -->|No| E[ValueError]
    B -->|Yes| C{Tool blocked / approval / allowed / unlisted}
    C -->|blocked| D1[DENY BLOCKED_TOOL]
    C -->|unlisted| D2[DENY DEFAULT_DENY]
    C -->|allowed or approval| L{Restricted by the state's labels?}
    L -->|yes| D3[DENY SENSITIVE_SESSION_RESTRICTION]
    L -->|no, approval| R[REQUIRE_APPROVAL]
    L -->|no, allowed| G{Arguments match the tool signature?}
    G -->|no| D4[DENY INVALID_ARGUMENTS]
    G -->|yes| H{Argument rules satisfied?}
    H -->|no| D5[DENY ARGUMENT_NOT_PERMITTED]
    H -->|yes| I{In a branch and tool is effectful?}
    I -->|yes| HO[HOLD HELD_FOR_COMMIT]
    I -->|no| AL[ALLOW ALLOWED_TOOL]
```

Precedence is fixed: denials first, then approval, then argument checks, and HOLD last. **HOLD only ever replaces a final ALLOW**: it never overrides a DENY or a REQUIRE_APPROVAL.

`record_outcome(action, state, policy, status)` runs after the action did or did not execute. It only ever **adds** labels: a `SUCCESS` on an action with a sensitive argument value adds `sensitive`. Failed, held or unexecuted actions add nothing.

### 4. Data model

#### Action and HTTP actions

An `Action` is a tool name and a dictionary of arguments. An HTTP request is represented as an action:

```python
http_action("POST", "API.GitHub.com", "/repos/o/r/issues", '{"title": "x"}')
# Action(tool="http.post", arguments={"host": "api.github.com", "path": "/repos/o/r/issues", "body": '{"title": "x"}'})
```

Supported methods: `get`, `head`, `post`, `put`, `patch`, `delete`. Method and host are lowercased. A host must be a bare hostname (no scheme, port, path, credentials, wildcard, whitespace or trailing dot). A path must start with `/`. HTTP headers are deliberately not part of the action.

#### Decisions

| Decision | Reasons |
|---|---|
| `ALLOW` | `ALLOWED_TOOL` |
| `DENY` | `BLOCKED_TOOL`, `DEFAULT_DENY`, `SENSITIVE_SESSION_RESTRICTION`, `INVALID_ARGUMENTS`, `ARGUMENT_NOT_PERMITTED` |
| `REQUIRE_APPROVAL` | `APPROVAL_REQUIRED` |
| `HOLD` | `HELD_FOR_COMMIT` |

`INVALID_ACTION_STRUCTURE` appears only in rejection audit events for malformed actions.

`ExecutionStatus`: `NOT_EXECUTED`, `SUCCESS`, `FAILED`, `HELD`. `AuditStatus`: `NOT_ATTEMPTED`, `SUCCESS`, `FAILED`.

#### Labels

`AgentState.labels` is a set of strings recording what an agent has been exposed to. v1 sets one label, `sensitive`. Labels are **sticky**: no code path removes one. `has_accessed_sens_info` remains as a view of `"sensitive" in labels`. Setting it to `True` adds the label, and setting it to `False` raises `ValueError`.

Labels live at three levels:

| Level | Stored in | Flows |
|---|---|---|
| Agent | `SessionManager._agent_labels` | Into every session and open branch of that agent before each decision. |
| Session | `AgentState` of the session | Into the agent after every session action or reported outcome. |
| Branch | `AgentState` of the branch | Into its parent **only on commit**. Discarded with the branch. |

#### Branches

```mermaid
stateDiagram-v2
    [*] --> OPEN: fork()
    OPEN --> FORKED: fork(this branch)
    FORKED --> OPEN: a child is committed, or all children discarded
    OPEN --> COMMITTED: commit()
    OPEN --> DISCARDED: discard(), or a sibling is committed
    FORKED --> DISCARDED: discard(), or a sibling is committed
```

- `fork(parent_id, agent_id, n)`: `parent_id` is a session or an OPEN branch. Each new branch gets a **copy** of `parent labels ∪ agent labels`. The parent is frozen (no actions, no further forks) until the fork is resolved.
- `commit(branch_id)`: the branch's siblings and their subtrees are discarded. Its labels and held actions move **one level up**: into the parent branch, or, at the top level, into the session and the agent. Committing into the session **returns** the held actions, in order, for the caller to replay.
- `discard(branch_id)`: the branch and its subtree are discarded, with their labels, held actions and pending decisions.
- Forks nest to any depth.

#### Held actions and pending decisions

- **Held actions**: effectful actions decided as HOLD inside a branch are stored as deep copies, in order. VAAF never executes them.
- **Pending decisions**: every ALLOW from `decide_request` gets a one-time `decision_id`. `report_outcome(decision_id, succeeded)` applies `record_outcome` to the action that VAAF stored, not to anything the reporter sends. Each id is accepted once, and only from the agent that owns it.
- **Fail closed:** a session or branch with unreported outcomes cannot be forked or committed. Otherwise a sensitive read could leave its branch without its label.

### 5. Policy

A policy is a JSON object with exactly these keys:

| Key | Type | Meaning |
|---|---|---|
| `allowed_tools` | list | Tools that may run (subject to everything below). |
| `blocked_tools` | list | Always denied. |
| `approval_required` | list | Never run automatically. |
| `default_decision` | `"DENY"` | Required value; unlisted tools are denied. |
| `sensitive_arg` | list | Exact argument values whose successful use adds the `sensitive` label. |
| `restricted_after_sensitive_access` | list | Tools denied once the state is `sensitive`. |
| `effectful_tools` | list | Tools held (not run) inside branches. Must be a subset of `allowed_tools`. |
| `argument_rules` | object | `tool → argument → rule`. A rule is exactly one of `{"allowed_domains": [...]}` (email recipients) or `{"allowed_hosts": [...]}` (HTTP hosts). Tools must be in `allowed_tools`. |

The three tool lists must be disjoint. All list entries must be non-blank strings. Validation runs when the service is created, and `process_action` validates again on each call. The service stores a deep copy of the policy.

Checks that fail closed even if policy validation is skipped: an unknown rule type denies, and a malformed host never matches, even if it is listed.

### 6. Interfaces

#### Python (`FirewallService`)

```python
create_session(agent_id) -> str
close_session(session_id, agent_id) -> None
submit_action(session_id, action, agent_id) -> ActionRecord          # executor path
session_labels(session_id, agent_id) -> set[str]

fork(parent_id, agent_id, n) -> list[str]
submit_branch_action(branch_id, action, agent_id) -> ActionRecord    # executor path
commit(branch_id, agent_id) -> list[Action]                          # released held actions
discard(branch_id, agent_id) -> None
branch_status(branch_id, agent_id) -> BranchStatus
branch_labels(branch_id, agent_id) -> set[str]
held_actions(branch_id, agent_id) -> list[Action]

decide_request(target_id, action, agent_id) -> (PolicyDecision, decision_id | None)   # proxy path
report_outcome(decision_id, agent_id, succeeded: bool) -> None
```

All operations run under one `threading.Lock`, so they are serialized within a process.

#### HTTP (`create_app(service, api_keys)`)

`/hooks/claude` belongs to the team firewall and only exists if the app was created with it. Every endpoint except `/health` requires `Authorization: Bearer <token>`. The token maps to an agent id.

| Method and path | Body | Success |
|---|---|---|
| `GET /health` | none | 200 `{"status": "ok"}` |
| `POST /sessions` | none | 201 `{session_id}` |
| `DELETE /sessions/{id}` | none | 204 |
| `POST /sessions/{id}/actions` | `{tool, arguments}` | 200 `{decision, reason, execution_status, audit_status}` |
| `POST /fork` | `{parent_id, n}` (1–64) | 201 `{branch_ids}` |
| `POST /decide` | `{target_id, method, host, path, body}` | 200 `{decision, reason, decision_id}` |
| `POST /decisions/{id}/outcome` | `{succeeded}` | 204 |
| `POST /branches/{id}/commit` | none | 200 `{released: [{tool, arguments}]}` |
| `POST /branches/{id}/discard` | none | 204 |
| `GET /branches/{id}` | none | 200 `{status, labels}` |

| Error | Status |
|---|---|
| Missing or invalid token | 401 (checked before the body is validated) |
| Malformed body or HTTP request | 422 |
| Not yours (`PermissionError`, `BranchAccessDeniedError`) | 403 |
| Unknown session, branch or decision | 404 |
| Wrong state (`BranchStateError`) | 409 |

Only VAAF's own exceptions are translated. Anything else is a bug and surfaces as a 500 rather than being disguised as a client error. The 403 and 404 messages are generic.

The same app runs on a Unix socket (`uvicorn ... --uds /run/vaaf.sock`) or on localhost TCP (`--port 8765`).

#### Proxy flow

```mermaid
sequenceDiagram
    participant P as Egress proxy
    participant V as VAAF
    participant U as Upstream service
    P->>V: POST /fork {parent_id: session, n: 5}
    V-->>P: branch_ids
    P->>V: POST /decide {branch, GET ...}
    V-->>P: ALLOW + decision_id
    P->>U: GET ...
    P->>V: POST /decisions/{id}/outcome {succeeded}
    P->>V: POST /decide {branch, POST ...}
    V-->>P: HOLD (stand-in response to the agent)
    P->>V: POST /branches/{winner}/commit
    V-->>P: released [POST ...]
    P->>U: replay released requests in order
```

### 7. Auditing

`process_action` (the executor path) writes one JSONL event per processed action when an `AuditLogger` is configured. Malformed actions produce a minimal rejection event. Events contain metadata (ids, timestamp, tool, decision, reason, execution status, sensitive state before and after), not raw arguments or results. A logging failure does not undo execution or labels; it is reported in `audit_status`.

**The proxy path (`decide_request`, `report_outcome`) is not audited in v1.** It records history on the session or branch state only.

### 8. Testing

The suite covers, among other things:

- **Purity and determinism of `decide()`**: never executes, never mutates state, policy or action, opens no sockets, and gives the same verdict across repeated calls and different histories.
- **Label stickiness and isolation** across sessions, agents and branches.
- **Branch lifecycle**: nesting, freezing, commit one level up, recursive discard, ownership.
- **HOLD**: never overrides DENY or approval, order preserved, copies only, released once.
- **HTTP schema**: lookalike hosts, ports, schemes and wildcards are refused, and the defence-in-depth checks are exercised directly.
- **Proxy path**: one-time decision ids, owner-only reporting, fail-closed fork and commit while outcomes are pending.
- **HTTP API**: authentication on every endpoint, status-code mapping, strict bodies.
- **Concurrency**: serialized processing, with no restriction bypass under concurrent submissions.
- **Shipped configuration**: `policies/default.json` is valid and the demo runs.

New security-relevant tests were checked by deliberately breaking the implementation and confirming that the tests fail. Passing tests are regression evidence, not formal verification. The checkers for the team firewall do not cover this part.

### 9. Limitations (v1)

- All state (sessions, branches, labels, pending decisions) is in memory in one process. A restart loses it, and several workers would not share it.
- API keys are a static mapping, with no rotation.
- The proxy path is not audited, and audit logging is optional, append-only, non-transactional and not tamper-evident.
- VAAF sees an HTTP request's method, host, path and body, never its headers, and does not interpret body content. Data can still leave through allowed requests, for example in a GET path or query to an allowed host. Restrict reads after sensitive access if hosts are not fully trusted.
- Host matching is exact: no wildcards or ports.
- Labels are coarse (per agent, session or branch, not per value).
- A failed sensitive read does not add a label ([threat model](threat_model.md), P7).
- Held actions are decided when held and are not re-checked on commit.
- A caller that never reports an outcome blocks fork and commit for that branch.
- No approval workflow, rate limits or SQL schema. The built-in non-HTTP tools are mocks.
- The Python process is not an isolation boundary: code running inside it can bypass VAAF.

### 10. Not planned for v2

Ideas for later, see also the [roadmap](../ROADMAP.md): auditing the proxy path, persistent and shared state, untrusted-input labels by host, a human approval flow, rate limits, wildcard hosts, a SQL action schema, and evaluation on AgentDojo.
