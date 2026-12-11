# VAAF — System Architecture

## 1. Overview

VAAF (Verifiable Agent Action Firewall) is an experimental, deterministic, model-independent security framework for controlling actions proposed by autonomous AI agents. It separates probabilistic agent reasoning from deterministic authorization, input validation, tool execution, security state management and auditing.

The current prototype provides an in-process service interface, session ownership checks, agent-level sensitivity tracking and simulated tool execution. It does not yet provide an authenticated network interface, isolated execution or automated policy verification. Its intended trust model is described in the [threat model](threat_model.md).

## 2. Current Architecture

```mermaid
flowchart TD
    C[Caller / future authenticated API] -->|Agent identity, session ID, action| S[FirewallService]
    P[Trusted policy configuration] --> S
    subgraph VAAF[Trusted VAAF process]
        S --> M[SessionManager]
        M <--> SS[(Session states)]
        M <--> AS[(Sensitive agent identities)]
        S -->|Owned state and internal policy| F[Firewall coordinator]
        F --> V[Validator]
        F --> E[Policy engine]
        F --> X[Registered mock executor]
        F --> L[Optional audit logger]
        L --> J[(JSONL audit file)]
        F -->|ActionRecord or exception| S
    end
    S -->|Result or rejection| C
```

The service is the intended public programming interface. It owns a validated copy of the policy, a session manager and an optional audit logger. The firewall remains an internal action-processing component. The depicted trust boundary is an architectural assumption, not an isolation mechanism enforced by Python.

The caller supplies an agent identity in the current Python interface. It must be treated as a trusted identity supplied by a future authentication layer, not as proof that the caller is that agent.

### Request processing

```mermaid
flowchart TD
    A[Submit action] --> B[Retrieve session and check ownership]
    B -->|Unknown or wrong owner| R[Raise KeyError or PermissionError]
    B -->|Owned| C[Synchronize agent sensitivity into session]
    C --> D[Validate policy and action structure]
    D -->|Invalid policy| I[Raise ValueError]
    D -->|Malformed action| J[Attempt safe rejection audit]
    J --> I
    D -->|Valid| E[Evaluate policy]
    E -->|DENY or REQUIRE_APPROVAL| N[Not executed]
    E -->|ALLOW| V[Validate tool arguments]
    V -->|Invalid| N2[DENY: INVALID_ARGUMENTS]
    N2 --> N
    V -->|Valid| X[Execute tool]
    X -->|Success| U[Update sensitivity if classified sensitive]
    X -->|Handled failure| H[Construct ActionRecord]
    U --> H
    N --> H
    H --> L[Attempt optional audit and record audit status]
    L --> M[Append completed record to history]
    M --> F[Finally: propagate session sensitivity to agent]
    I --> F
    X -. Unexpected exception .-> F
    F --> O[Return result or propagate exception]
```

The service calls the firewall once per accepted submission. Ownership is verified before processing. The `finally` block propagates a sensitivity flag already set by the firewall even if subsequent processing raises an exception. It does not recover sensitivity if an exception occurs before that flag is set.

## 3. Core Components

| Component | Responsibility |
|---|---|
| `models.py` | Actions, policy decisions, reason codes, execution and audit statuses, action records, session state and audit events. |
| `policy_engine.py` | Deterministic stateful authorization and argument-based sensitivity classification. |
| `validator.py` | Policy schema, action structure and tool argument validation. |
| `executor.py` | Registration and dispatch of simulated tools. |
| `firewall.py` | Validation, authorization, execution, session sensitivity updates, history and audit handling. |
| `audit.py` | Normal and rejection event construction; JSONL append logging. |
| `session_manager.py` | UUID-based session lifecycle, ownership checks and in-memory agent sensitivity tracking. |
| `service.py` | Trusted orchestration, policy ownership, session access control and sensitivity synchronization. |
| `policies/default.json` | Configurable security rules. |
| `examples/basic_demo.py` | Simulated authorization demonstration; migrate callers to the service interface as appropriate. |
| `tests/` | Unit and integration regression tests. |

## 4. Data Models

### Action

A tool name (`tool`) and a dictionary of structured arguments (`arguments`).

### Decision and Decision_Reason

`Decision` has three outcomes: `ALLOW`, `DENY` and `REQUIRE_APPROVAL`.

| Reason | Decision | Meaning |
|---|---|---|
| `ALLOWED_TOOL` | `ALLOW` | Explicitly permitted tool. |
| `BLOCKED_TOOL` | `DENY` | Explicitly blocked tool. |
| `DEFAULT_DENY` | `DENY` | No explicit authorization. |
| `APPROVAL_REQUIRED` | `REQUIRE_APPROVAL` | Approval is required; no execution occurs. |
| `SENSITIVE_SESSION_RESTRICTION` | `DENY` | The tool is restricted after sensitive access. The existing enum name is retained even though sensitivity is now propagated across an agent's sessions. |
| `INVALID_ARGUMENTS` | `DENY` | An otherwise allowed action fails argument validation. |
| `INVALID_ACTION_STRUCTURE` | `DENY` | A malformed action is rejected; this reason appears in its optional rejection audit event. |

`PolicyDecision` is a frozen dataclass combining a decision and its reason.

### ExecutionStatus and AuditStatus

Execution and audit outcomes are independent of authorization.

| Type | Values |
|---|---|
| `ExecutionStatus` | `NOT_EXECUTED`, `SUCCESS`, `FAILED` |
| `AuditStatus` | `NOT_ATTEMPTED`, `SUCCESS`, `FAILED` |

An action may be allowed and executed successfully even if audit logging fails. Audit success means the append operation returned without a handled error; it does not guarantee durable storage.

### ActionRecord

Contains an `Action`, a `PolicyDecision`, `executionstatus` and `audit_status`. Records are stored in the session's in-memory history. Tool return values are not currently exposed through this record.

### AgentState and agent-level sensitivity

`AgentState` represents a session and holds `agent_id`, `session_id`, history and `has_accessed_sens_info`. Each session has a separate history and a local sensitivity flag.

`SessionManager` maintains two internal collections:

```python
self._sessions: dict[str, AgentState] = {}
self._sensitive_agents: set[str] = set()
```

The set represents agent-level sensitivity within the service instance. Session flags are synchronized lazily before action processing; inactive sessions may temporarily hold an older flag. Sessions created after an agent becomes sensitive inherit that status immediately.

### AuditEvent

A frozen dataclass containing selected event metadata:

| Field | Type |
|---|---|
| `action_id` | UUID4 string |
| `timestamp` | ISO 8601 UTC string |
| `agent_id`, `session_id`, `tool` | String |
| `decision`, `reason`, `execution_status` | String |
| `sensitive_state_before`, `sensitive_state_after` | Boolean |

The audit event describes effective session sensitivity at processing time, after the service's initial synchronization. It does not contain raw tool arguments or results, or the audit status of its own write.

## 5. Architectural Design Decisions

### Deterministic authorization and default deny

The policy engine checks blocked, approval-required and allowed tools in that order. Unlisted tools are denied. Existing denials retain their original reason. A sensitive-state restriction overrides otherwise allowed or approval-required actions. Tool argument validation can then deny an otherwise allowed request.

### Layered validation and trusted configuration

The service rejects invalid policies during construction and stores a deep copy to protect its configuration from subsequent changes to the caller's original dictionary and nested lists. The firewall still validates policy on each request.

Policy validation requires exactly the configured keys, lists of non-blank strings, a `DENY` default and disjoint allowed, blocked and approval-required lists. Conditional restrictions may overlap these lists.

Action validation requires an `Action`, a non-blank string tool name and a dictionary with string keys. For otherwise allowed tools, argument validation checks registry membership, uses `inspect.signature().bind()` to bind keyword arguments and checks exact types for supported concrete annotations (`str`, `int`, `float`, `bool`). Semantic validation and general Python typing are not supported.

### Separation of authorization and execution

Only allowed actions with valid tool arguments reach the executor. Denied actions and actions requiring approval are not executed. The coordinator handles `ValueError`, `FileNotFoundError` and `TypeError` from execution as failures. Successful execution of a classified sensitive action sets the session flag. Sensitivity classification matches top-level argument values exactly against `sensitive_arg`; it is not content inspection or information-flow tracking.

### Service facade and ownership

`FirewallService` exposes the following interface (using the current argument order):

```python
create_session(agent_id: str) -> str
submit_action(session_id: str, action: Action, agent_id: str) -> ActionRecord
close_session(session_id: str, agent_id: str) -> None
```

The session manager generates UUID4 identifiers and stores the corresponding state. `get_owned_session()` retrieves the stored session and compares its owner with the supplied trusted identity. Unknown sessions raise `KeyError`; wrong-owner requests raise `PermissionError`. Submission and closure both require ownership. Session state is not accepted from the caller through the service methods.

The internal `get_session()` and `get_owned_session()` methods return mutable state references and are intended only for trusted components. Python's underscore convention does not enforce security isolation.

### Monotonic agent-level sensitivity

The previous session-only model allowed an agent to escape restrictions by creating another session. In the revised model:

1. New sessions inherit sensitivity from the agent-level set.
2. Before each owned submission, a sensitive agent's session flag is set to `True`.
3. The firewall processes the action once and updates the flag on successful sensitive access.
4. In `finally`, a true session flag is propagated back to the agent-level set.
5. Closing a session removes its session state but never removes the agent from the sensitive set.

For agent identity `a`, let `S_t(a)` be 1 when `a` belongs to the sensitive set after operation `t`, and 0 otherwise. The intended invariant is:

`S_(t+1)(a) >= S_t(a)`

After a successfully classified sensitive access, all subsequent submissions by the same identity for tools in `restricted_after_sensitive_access` must be denied, regardless of which owned session is used. This is a conditional property of sequential operation within one service instance; it is not a formal proof or a guarantee against identity changes, restarts or concurrent requests.

### Structured auditing and failure handling

`create_audit_event()` extracts metadata and creates a UUID4 and UTC timestamp at event construction. `AuditLogger.log()` serializes the dataclass and appends one UTF-8 JSON object per line. Ordinary actions return an `ActionRecord` with the final audit status. A handled `OSError` during logging does not erase execution results or security state.

A malformed action is rejected with `ValueError`. If logging is configured, `create_rejection_event()` constructs a minimal event using `tool="UNKNOWN"`, `DENY`, `INVALID_ACTION_STRUCTURE`, and `NOT_EXECUTED`, without inspecting malformed input. If logging fails, the validation error reports the audit failure. Malformed requests do not create action-history records.

Invalid policies and ownership failures occur outside this action audit path. No logger means no persistent action audit. Raw arguments and results are excluded from JSONL events, but metadata may still be sensitive and raw arguments remain in action history.

### Example of service usage

The following illustrative example uses the current service interface and default mock policy. Run from the repository root with the package installed.

```python
import json
from pathlib import Path

from VAAF.audit import AuditLogger
from VAAF.models import Action, Decision, ExecutionStatus
from VAAF.service import FirewallService

policy = json.loads(Path("policies/default.json").read_text(encoding="utf-8"))
service = FirewallService(policy, AuditLogger("audit.jsonl"))

agent_id = "agent1"  # Trusted identity in this local demonstration.
session_a = service.create_session(agent_id)
session_b = service.create_session(agent_id)
email = Action("send_email", {"recipient": "external@example.com", "body": "Hello"})

assert service.submit_action(session_a, email, agent_id).executionstatus == ExecutionStatus.SUCCESS
read = service.submit_action(session_a, Action("read_file", {"path": "passwords.txt"}), agent_id)
assert read.executionstatus == ExecutionStatus.SUCCESS
assert service.submit_action(session_b, email, agent_id).policy_decision.decision == Decision.DENY

service.close_session(session_a, agent_id)
service.close_session(session_b, agent_id)
session_c = service.create_session(agent_id)
assert service.submit_action(session_c, email, agent_id).policy_decision.decision == Decision.DENY
```

The email operation is simulated. The example illustrates cross-session restrictions, not actual transmission of sensitive data.

## 6. Testing Strategy

Pytest unit and integration coverage includes:

- Policy decisions, reason precedence, default deny and pure evaluation.
- Tool registration and dispatch, argument validation and policy schema checks.
- Firewall execution control, sensitivity transitions and history.
- JSONL schema, appending, metadata, malformed rejection logging and audit failure reporting.
- Session creation, UUIDs, history isolation, lifecycle and ownership checks.
- Service configuration isolation, action submission, audit integration and rejection before firewall processing.
- Cross-session sensitivity, including older and newly created sessions, closure and reopening, and different agent identities.
- Failed sensitive access, audit failure, exceptions after a sensitive flag has been set, and one executor invocation per successful submission.

The latest cross-session regression suite was prepared for these properties; the current full-suite result must be verified against the latest checkout. The previous CI configuration runs Python 3.11–3.13. Passing tests provide regression evidence, not formal verification.

## 7. Current Limitations

- Agent identity is a trusted input in the local service; authentication and a network boundary are not implemented. UUIDs are identifiers, not authentication credentials.
- Agent sensitivity and session history are in memory. Restarting or creating another service instance resets the tracked state. No shared store or concurrency controls are implemented.
- Concurrent submissions could interleave authorization and sensitivity updates; the invariant currently assumes sequential processing.
- Session resets cannot clear sensitivity for the same identity within one instance, but identity changes and information sharing between identities are not prevented.
- Exact argument matching can miss aliases, nested data and indirect disclosures. Real tools can disclose data or partially execute before reporting failure.
- No real tool isolation, credential isolation or enforcement against direct executor access is implemented. The registry and internal objects are mutable, and returned records may alias in-memory history.
- No approval workflow or production-grade tool argument semantics are implemented.
- Auditing is optional, post-execution, non-transactional and not tamper-evident. Ownership failures, lifecycle events and invalid policies are not covered by the current action audit path. Unexpected errors may interrupt recording.
- One execution per submission is not an exactly-once delivery guarantee across retries or crashes.
- Automated verification, external AI integration and empirical benchmarking remain unimplemented.

## 8. Planned Architecture

1. Authenticated REST interface and trusted identity derivation; keep policy and state server-owned.
2. Model-independent agent integration and controlled tool-result delivery.
3. Execution isolation, lifecycle controls, and a defined concurrency/persistence model before stronger deployment guarantees are claimed.
4. Finite-state policy abstraction, explicit security invariants, automated reachability analysis and counterexample generation.
5. Reproducible benchmarks comparing stateless and stateful authorization, including security effectiveness and performance overhead.

The verifier must state its assumptions about actions, state transitions and execution outcomes. Verification of an abstraction alone does not establish security of the full runtime.

## 9. Project Status

VAAF currently demonstrates deterministic authorization, layered validation, simulated execution, structured audit handling, service-owned session state, ownership checks and agent-level sensitivity propagation.

The research objective is to investigate verifiable runtime authorization for AI agent actions. The next development milestone is the REST service interface. Automated verification, counterexample generation and empirical evaluation remain future work.

VAAF is an experimental research prototype, not a production security product.
