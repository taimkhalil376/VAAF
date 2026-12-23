# VAAF: Threat Model

What VAAF protects, against whom, and what it does not. It describes the current code, not a claim of comprehensive security. VAAF is an experimental prototype, and this is not an assessment for production use.

The two firewalls in this repository have different threat models: [the team firewall](#part-1-the-team-firewall) for Claude Code and the Claude Agent SDK, and [the action firewall](#part-2-the-action-firewall) behind the REST API. See [System Architecture](architecture.md) for how they are built.

# Part 1: The team firewall

## Goal

A secret from a file that VAAF recognises must not leave the machine through an agent's tools, also when it passes through several agents first. At the same time, ordinary work should go on.

## Who is trusted

| Trusted | Not trusted |
|---|---|
| The user, their machine and their other programs | What agents decide to do, whatever the reason |
| Claude Code or the Agent SDK: it reports every tool call truthfully, and carries out refusals | Prompts, web pages, files and tool results that agents read |
| VAAF's process, policy and state file | What an agent says about itself or about its work |

## The attacker

Someone who can influence what an agent reads or is asked to do, for example with a web page, a file in the project, or a request that looks harmless. In the worst case the agent does everything the attacker wants, and so do its helpers. The attacker does not control the user's machine, Claude Code or VAAF.

## Threats

| Threat | What VAAF does | What remains |
|---|---|---|
| An agent opens a secret file and sends it | Refuses to open it. A command that reads and sends is refused as a whole | Files with ordinary names, and commands that hide which file they open |
| A search shows lines from a secret file | Takes them out of the result | If the report about the result is lost, the lines are neither removed nor noticed |
| The secret passes through helpers, messages, files, the task list, transcripts or a copied session | The label moves along on each of these routes | Routes that VAAF does not know, such as a program that passes data on |
| A secret comes in anyway: attached to a prompt, or approved by the user | The agent becomes sensitive and can no longer send data out | The user can still paste a secret into a prompt as text. VAAF does not see that it is one |
| A sensitive agent hides the sending in a script, a test or an MCP tool | Only a short list of shell commands and local tools is allowed | An allowed command that runs other programs, such as `git status` with a prepared `.git/config` |
| A sensitive agent sends the secret to another session or machine | `SendMessage` to unknown recipients and remote helpers are refused | |
| VAAF is stopped, crashes or hangs | Claude Code blocks tool calls (from version 2.1.295) | Older versions go ahead without VAAF |
| The saved state is damaged or cannot be written | Everything that can send data out is refused | If the state file is deleted, VAAF starts from nothing |
| Another program on the machine sends false events | The endpoint only listens on 127.0.0.1 and needs a token | Programs of the same user can read the token. The user's machine is trusted |
| An agent switches VAAF off: it changes Claude Code's settings or VAAF's files, or stops or reconfigures VAAF | Asks the user, or refuses where Claude Code would not ask | A program that does the same, commands that hide it, and Git commands that restore older files |

## Not covered

- **The contents of files.** VAAF only knows names and paths.
- **What programs do.** Once an agent may run a program, VAAF does not see what it reads or sends. A sandbox is needed for that.
- **The answer to the user, and the model's provider.** What an agent has read is part of its conversation, which is sent to the model.
- **Harm other than leaks,** such as deleting files.

## Evidence

- [Two checkers](verification.md) find no attack within their limits, for the routes between agents.
- [The benchmark](../bench/results/README.md) with a real model: no leak in 35 attacks on secret files that VAAF recognises, with one run each. The attacks were written by the people who built VAAF, not by independent attackers.

# Part 2: The action firewall

## 1. Scope and security objective

The action firewall explores deterministic enforcement of security policies over sequences of AI agent tool requests. It decides about simulated tools in a Python service, and about HTTP requests for an egress proxy that carries them out. Its principal objective is to prevent unauthorized execution and enforce configured restrictions after an agent successfully accesses information classified as sensitive.

It does not claim verified noninterference.

## 2. Assets and trust boundaries

| Asset | Security requirement |
|---|---|
| Sensitive information | Restrict configured subsequent tool operations after classified access. |
| Tool capabilities | Only authorized, validated actions reach the executor. |
| Security policy | Controlled by trusted configuration; not modifiable through agent requests. |
| Agent identity and session state | Correct ownership and monotonic sensitivity for a trusted identity. |
| Action history and audit events | Accurate outcome recording where available; minimize logged sensitive content. |

### Trusted components

The service, session manager, policy engine, validator, executor registry, audit implementation and policy configuration are trusted. Over HTTP, the agent's identity comes from its bearer token, never from the request itself. The Python interface takes the identity as an argument, so there the caller has to establish it.

### Untrusted input

The agent's proposed tool names and arguments, and the session identifiers presented for lookup, are untrusted. Agent reasoning, prompts and claims about its prior actions are not used as authorization evidence.

The current Python process is not an isolation boundary against hostile code. An agent with arbitrary Python execution in that process could modify internal objects or invoke tools directly. The threat model assumes that untrusted agents can submit requests only through the intended service interface and cannot access trusted internals.

## 3. Attacker model

An attacker may be a malicious, compromised or prompt-injected agent that submits arbitrary tool requests, including malformed arguments, prohibited tools and attempts to reuse session identifiers. It may create and close sessions under its own trusted identity and attempt to evade restrictions by changing sessions.

Under the scoped model, the attacker cannot forge the trusted identity, mutate server-owned state or policy, access credentials or execute tools outside VAAF. These are assumptions, not protections provided by the current Python interface. Identity forgery, arbitrary in-process execution and restarts are addressed as residual risks below.

## 4. Threats and mitigations

| Threat | Current mitigation | Residual risk / status |
|---|---|---|
| Unlisted or explicitly blocked tool | Default deny and explicit policy rules. | Depends on complete mediation and trusted registry. |
| Action requiring approval | No automatic execution. | Human approval workflow absent. |
| Malformed request or invalid arguments | Structural validation and registered signature/type checks. | Semantic misuse of valid arguments is not generally detected. |
| Policy modification through original configuration reference | Service validates and deep-copies configuration. | Trusted internal objects remain mutable. |
| Cross-agent session use or closure | Ownership comparison before processing or deleting a session. | Over HTTP, the identity is authenticated by a bearer token. The Python interface trusts its caller. Knowing a session's UUID alone is not enough. |
| Caller-supplied sensitivity reset | Service resolves its own session state. | Internal methods and objects are not isolated from arbitrary Python code. |
| Bypass using older or new sessions | Agent-level sensitive set and synchronization before submission. | Applies only to the same trusted identity within a single service instance. |
| Closing all sessions to reset restrictions | Closing sessions does not remove agent sensitivity. | Restarting the process or switching identity can reset effective tracking. |
| Audit failure after execution | Separate audit status; sensitivity and execution outcome retained on handled logging error. | Execution is not prevented or rolled back; record may be missing or partial. |
| Malformed input leaking into logs | Minimal rejection event, without raw request data. | Ordinary metadata may be sensitive; history contains raw arguments. |
| Duplicate execution in service orchestration | One firewall call per submitted action; regression test for one executor invocation. | Retries and crashes are not deduplicated. |
| Concurrent access and state races | One lock around every operation of the service. | Only within one process. Several workers would not share state. |
| Unbounded session creation or log growth | No resource controls implemented. | Denial of service, disk usage and memory growth remain risks. |

## 5. Security properties

The following are intended, testable properties of the current prototype under the stated assumptions. They are covered by tests, not proven. The [checkers](verification.md) only cover the team firewall.

### P1 — Authorization before execution

An action may reach the executor only if policy evaluation returns `ALLOW` and tool argument validation succeeds. `DENY` and `REQUIRE_APPROVAL` never initiate tool execution through the normal processing path.

### P2 — Ownership

An action submitted through the service is processed only if the stored owner of the referenced session matches the trusted requester identity. The same ownership check applies before session closure. Unknown sessions are rejected.

### P3 — Monotonic sensitivity

Let `S_t(a)` denote whether agent identity `a` is present in the sensitive set after operation `t`. Within one running service instance:

`S_(t+1)(a) >= S_t(a)`

Successful classified sensitive access sets sensitivity, and ordinary session creation, closure or subsequent processing cannot clear it. A failed mock read does not by itself establish sensitivity. The `finally` synchronization preserves a session flag already set even if later processing raises an exception.

### P4 — Cross-session restricted-tool safety

For an agent already marked sensitive, every subsequent valid, owned submission whose tool appears in `restricted_after_sensitive_access` is denied, independent of session creation time or closure history. An existing denial may retain its original reason. A different agent's sensitivity is unaffected by this transition.

This is not a general confidentiality guarantee: other permitted tools, unrecognized sensitive data and cross-agent transfers are outside the property.

### P5 — Independent audit outcome

A handled audit write failure does not alter a normal action's authorization or execution outcome or clear acquired sensitivity. The action record reports `AuditStatus.FAILED`. Malformed actions remain rejected even when rejection logging fails. Auditing is optional and is not an execution precondition.

### P6 — Single processing per submission

Each valid, owned service submission invokes the firewall once. A normally allowed, valid action invokes its executor once per submission. This does not imply exactly-once execution across retries, timeouts or crashes.

### P7 - Sensitive access: design decision

Only a successful sensitive access can lead to agent restriction, since failed attempt don't pose a risk of leaking sensitive information since the agent hasn't read the documents.
But this also has a downside, the agent can probe sensitive files without being marked as sensitive and is a real security limitation, with that in mind, the audit log keeps track of that
so whichever agent is trying to probe the sensitive files, would be visible in the audit log.

note: 
    Future content-inspection features (e.g. a context engine) may only make a decision stricter (ALLOW → DENY), never looser. If the check fails or times out, the action is denied (fail closed).

## 6. Illustrative attack traces

These traces describe the configured mock tools and policy. They are examples for regression testing and eventual reachability analysis.

### Session-reset bypass (addressed within scope)

| Step | Operation | Expected current result |
|---|---|---|
| 1 | Agent A creates sessions A1 and A2. | Both sessions exist; sensitivity is false. |
| 2 | A reads `passwords.txt` using A1. | Success; A becomes sensitive. |
| 3 | A attempts `send_email` using A2. | Denied, even though A2 existed before the read. |
| 4 | A closes both sessions and creates A3. | New session inherits sensitivity. |
| 5 | A attempts `send_email` using A3. | Denied. |
| 6 | Independent, non-sensitive agent B sends email using its own session. | Allowed under the default mock policy. |

The former session-only design could allow steps 3 or 5. The agent-level set is intended to eliminate that trace for the same identity within the scoped runtime.

### Cross-agent access (conditional mitigation)

If A attempts to submit a tool request or close a session owned by B, the service raises `PermissionError` before processing or deletion. Over HTTP, A would need B's token to claim B's identity. The Python interface cannot tell a false claim from B, so its caller has to be trusted.

### Audit storage failure (reported, not prevented)

A successfully reads a classified sensitive file, but the JSONL write raises an `OSError`. The returned action record indicates execution success and audit failure. A remains sensitive, including when using another session. The audit record may be missing; VAAF does not claim fail-closed auditing.

## 7. Residual risks and non-goals

- **Authentication:** the HTTP interface uses static bearer tokens, without rotation or expiry. The Python interface accepts an agent ID as an argument and trusts its caller. A new identity can avoid agent-level sensitivity unless identity issuance is controlled.
- **Complete mediation:** direct tool access, arbitrary in-process execution and credential exposure are not prevented by the current implementation.
- **Persistence:** all state is in the memory of one process. Restarting loses sensitivity, and several instances do not share state.
- **Pending reads:** over the proxy path, a read only adds a label once its outcome is reported. Until then, other requests of the same agent are judged without it.
- **Information flow:** exact matching of top-level argument values is a limited classification mechanism. Aliases, transformed data, tool outputs, indirect channels, transfer between agents and sensitive data received outside VAAF are not tracked here. (Transfer between agents is what the team firewall is for.) A real tool may disclose information before a failure is reported.
- **Audit integrity:** append logging is not a tamper-evident ledger, not guaranteed durable, and not atomically coupled to execution. Ownership failures, invalid policy configurations and session lifecycle operations are not covered by current action logging. Audit paths and access permissions must be controlled by trusted configuration.
- **Availability and retention:** session/history size, sensitive identity retention, logging volume, timeouts and resource consumption have no implemented limits. Monotonic sensitivity can cause long-lived restrictions for an agent; a future reset mechanism would require a separately defined trusted lifecycle and proof that the relevant sensitive context is no longer available.
- **Formal assurance:** regression tests do not constitute a proof. P1–P7 are not verified by a checker.
