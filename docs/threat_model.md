# VAAF — Threat Model

## 1. Scope and security objective

VAAF (Verifiable Agent Action Firewall) explores deterministic enforcement of security policies over sequences of AI agent tool requests. The current prototype mediates simulated tools through a Python service. Its principal objective is to prevent unauthorized execution and enforce configured restrictions after an agent successfully accesses information classified as sensitive.

This threat model describes the current implementation and its assumptions, not a claim of comprehensive security or verified noninterference. See [System Architecture](architecture.md) for the processing pipeline.

## 2. Assets and trust boundaries

| Asset | Security requirement |
|---|---|
| Sensitive information | Restrict configured subsequent tool operations after classified access. |
| Tool capabilities | Only authorized, validated actions reach the executor. |
| Security policy | Controlled by trusted configuration; not modifiable through agent requests. |
| Agent identity and session state | Correct ownership and monotonic sensitivity for a trusted identity. |
| Action history and audit events | Accurate outcome recording where available; minimize logged sensitive content. |

### Trusted components

The service, session manager, policy engine, validator, executor registry, audit implementation and policy configuration are trusted. A future authentication layer must establish the agent identity supplied to the service. In the current local prototype, this identity is assumed to be established by the trusted caller.

### Untrusted input

The agent's proposed tool names and arguments, and the session identifiers presented for lookup, are untrusted. Agent reasoning, prompts and claims about its prior actions are not used as authorization evidence.

The current Python process is not an isolation boundary against hostile code. An agent with arbitrary Python execution in that process could modify internal objects or invoke tools directly. The threat model assumes that untrusted agents can submit requests only through the intended service interface and cannot access trusted internals.

## 3. Attacker model

An attacker may be a malicious, compromised or prompt-injected agent that submits arbitrary tool requests, including malformed arguments, prohibited tools and attempts to reuse session identifiers. It may create and close sessions under its own trusted identity and attempt to evade restrictions by changing sessions.

Under the scoped model, the attacker cannot forge the trusted identity, mutate server-owned state or policy, access credentials or execute tools outside VAAF. These are assumptions, not protections provided by the current Python interface. Identity forgery, arbitrary in-process execution, concurrency and restarts are addressed as residual risks below.

## 4. Threats and mitigations

| Threat | Current mitigation | Residual risk / status |
|---|---|---|
| Unlisted or explicitly blocked tool | Default deny and explicit policy rules. | Depends on complete mediation and trusted registry. |
| Action requiring approval | No automatic execution. | Human approval workflow absent. |
| Malformed request or invalid arguments | Structural validation and registered signature/type checks. | Semantic misuse of valid arguments is not generally detected. |
| Policy modification through original configuration reference | Service validates and deep-copies configuration. | Trusted internal objects remain mutable. |
| Cross-agent session use or closure | Ownership comparison before processing or deleting a session. | Requires authenticated identity; UUID possession alone is insufficient. |
| Caller-supplied sensitivity reset | Service resolves its own session state. | Internal methods and objects are not isolated from arbitrary Python code. |
| Bypass using older or new sessions | Agent-level sensitive set and synchronization before submission. | Applies only to the same trusted identity within a single sequential service instance. |
| Closing all sessions to reset restrictions | Closing sessions does not remove agent sensitivity. | Restarting the process or switching identity can reset effective tracking. |
| Audit failure after execution | Separate audit status; sensitivity and execution outcome retained on handled logging error. | Execution is not prevented or rolled back; record may be missing or partial. |
| Malformed input leaking into logs | Minimal rejection event, without raw request data. | Ordinary metadata may be sensitive; history contains raw arguments. |
| Duplicate execution in service orchestration | One firewall call per submitted action; regression test for one executor invocation. | Retries and crashes are not deduplicated. |
| Concurrent access and state races | None beyond sequential execution assumption. | Requires synchronization or atomic state transitions before concurrent API handling. |
| Unbounded session creation or log growth | No resource controls implemented. | Denial of service, disk usage and memory growth remain risks. |

## 5. Security properties

The following are intended, testable properties of the current prototype under the stated assumptions. They are candidates for the future formal verifier, not proven theorems about the implementation.

### P1 — Authorization before execution

An action may reach the executor only if policy evaluation returns `ALLOW` and tool argument validation succeeds. `DENY` and `REQUIRE_APPROVAL` never initiate tool execution through the normal processing path.

### P2 — Ownership

An action submitted through the service is processed only if the stored owner of the referenced session matches the trusted requester identity. The same ownership check applies before session closure. Unknown sessions are rejected.

### P3 — Monotonic sensitivity

Let `S_t(a)` denote whether agent identity `a` is present in the sensitive set after operation `t`. Within one running service instance and sequential execution:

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

If A attempts to submit a tool request or close a session owned by B, the service raises `PermissionError` before processing or deletion. If A can falsely claim B's identity, the current interface cannot distinguish that claim from B; authentication is required to make the ownership check meaningful.

### Audit storage failure (reported, not prevented)

A successfully reads a classified sensitive file, but the JSONL write raises an `OSError`. The returned action record indicates execution success and audit failure. A remains sensitive, including when using another session. The audit record may be missing; VAAF does not claim fail-closed auditing.

## 7. Residual risks and non-goals

- **Authentication:** the Python interface accepts an agent ID as an argument. Before deployment, derive it from a trusted credential or server-authenticated principal; do not trust a request-body identity. A new identity can avoid agent-level sensitivity unless identity issuance is controlled.
- **Complete mediation:** direct tool access, arbitrary in-process execution and credential exposure are not prevented by the current implementation.
- **Concurrency and persistence:** sequential requests and a single service instance are assumed. Simultaneous reads and restricted operations may race. Restarting loses sensitivity. Distributed instances do not share state. Lifecycle authorization and state storage require an explicit design.
- **Information flow:** exact matching of top-level argument values is a limited classification mechanism. Aliases, transformed data, tool outputs, indirect channels, agent-to-agent transfer and sensitive data received outside VAAF are not tracked. A real tool may disclose information before a failure is reported.
- **Audit integrity:** append logging is not a tamper-evident ledger, not guaranteed durable, and not atomically coupled to execution. Ownership failures, invalid policy configurations and session lifecycle operations are not covered by current action logging. Audit paths and access permissions must be controlled by trusted configuration.
- **Availability and retention:** session/history size, sensitive identity retention, logging volume, timeouts and resource consumption have no implemented limits. Monotonic sensitivity can cause long-lived restrictions for an agent; a future reset mechanism would require a separately defined trusted lifecycle and proof that the relevant sensitive context is no longer available.
- **Formal assurance:** regression tests do not constitute a proof. The Claude Code team firewall is checked exhaustively for small teams ([Verification](verification.md)). P1–P7 of the service described here are not verified yet.

## 8. Next security work

For the REST milestone, keep identity, policy and state server-controlled; explicitly design authentication and authorization error handling, safe request decoding, and serialization of returned records. Preserve sequential processing or implement synchronization before allowing overlapping submissions. Avoid treating service restarts as a safe sensitivity reset for agents that retain context.

For the verification milestone, define a finite abstraction of agent identities, sessions, tool classes, execution outcomes and sensitivity transitions. Check properties P1–P4 first through reachability analysis and produce counterexample traces when violated. Audit outcomes and execution multiplicity can be included once modeled explicitly. Distinguish abstract-model verification from guarantees about real tool execution and the runtime implementation.

The scope of this document is the current experimental prototype. It is not a production deployment security assessment.
