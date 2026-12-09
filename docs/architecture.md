# VAAF — System Architecture

## 1. Overview

VAAF (Verifiable Agent Action Firewall) is a deterministic, model-independent security framework designed to control the execution of actions proposed by autonomous AI agents.

The architecture separates probabilistic AI reasoning from deterministic authorization, tool execution and security state management.

## 2. Current Architecture

```mermaid
flowchart TD
    A[Incoming Action] --> F[Firewall Coordinator]
    F --> P[Policy Engine]
    J[JSON Security Policy] --> P
    S[Agent Security State] --> P
    P --> D{Authorization Decision}

    D -->|ALLOW| E[Tool Executor]
    D -->|DENY| N[Not Executed]
    D -->|REQUIRE_APPROVAL| N

    E --> R{Execution Outcome}
    R -->|Success| U[Update Security State]
    R -->|Failure| H[Create Action Record]

    U --> H
    N --> H
    H --> S
    H --> O[Return Action Record]
```

## 3. Core Components

| Component | Responsibility |
|---|---|
| `models.py` | Defines actions, authorization decisions, execution statuses, action records and agent security state. |
| `policy_engine.py` | Performs deterministic and stateful authorization without modifying agent state. |
| `executor.py` | Executes registered simulated tools and reports execution outcomes through return values or exceptions. |
| `firewall.py` | Coordinates authorization, execution, security state updates and history recording. |
| `default.json` | Defines configurable security policies. |
| `tests/` | Contains unit and integration tests covering authorization, execution and stateful security behaviour. |

## 4. Data Models

### Action

Represents an operation requested by an agent, containing a tool name and structured arguments.

### Decision

Represents one of three authorization outcomes:

- `ALLOW`
- `DENY`
- `REQUIRE_APPROVAL`

### ExecutionStatus

Represents the outcome of an execution attempt:

- `NOT_EXECUTED`
- `SUCCESS`
- `FAILED`

### ActionRecord

Combines an action, its authorization decision and its execution status into a unified history record.

### AgentState

Maintains agent identity, session identity, action history and session-level sensitivity state.

## 5. Architectural Design Decisions

### Deterministic Authorization

Identical actions, policies and relevant security states produce identical authorization decisions.

### Default-Deny Authorization

Actions without explicit authorization are denied. Denial takes precedence over permission.

### Separation of Authorization and Execution

An authorized action is not necessarily a successfully executed action.

The policy engine determines whether execution is permitted, while the executor performs the operation. The firewall coordinator records the outcome and updates security state.

Denied actions and actions requiring approval are not executed automatically.

### Stateful Policy Enforcement

Authorization decisions consider the agent's current security state.

Following successful simulated access to sensitive information, configured tools may be restricted to prevent unauthorized information transfer.

### Selective Restrictions

Only tools specified by the stateful security policy receive additional restrictions after sensitive access. Other authorized operations may continue.

### Session-Level Sensitivity Tracking

A boolean sensitivity flag replaces repeated traversal of the action history.

Checking previous sensitive access requires O(1) time relative to the number of historical actions. Argument classification and policy lookup have separate computational costs.

For the current mock environment, sensitivity state is updated following successful execution of an action classified as sensitive.

### Decorator-Based Tool Registration

Tools are registered through a decorator-based registry, allowing new simulated tools to be introduced without modifying the executor's dispatch logic.

Only registered tools can be executed through the executor.

### Unified Action History

Authorization decisions and execution outcomes are stored together using ActionRecord objects.

This replaces separate history lists and reduces the possibility of inconsistent records.

### Separation of Responsibilities

The policy engine does not modify security state or execute tools. This makes authorization logic easier to test and provides a foundation for future automated policy verification.

## 6. Testing Strategy

VAAF uses pytest to verify its security behaviour.

The test suite is divided into:

- **Policy engine tests:** deterministic authorization and state-dependent decisions.
- **Executor tests:** tool dispatch, successful execution and error handling.
- **Firewall integration tests:** execution control, sensitivity state transitions and history recording.

Regression testing is used to ensure architectural changes preserve previously established security behaviour.

## 7. Current Limitations

- Tool execution is limited to a simulated environment.
- Sensitive argument detection relies on exact value matching.
- Security state and action history are stored in memory.
- Input and policy validation remain incomplete.
- Human approval workflows are not yet implemented.
- Process isolation and credential isolation are not implemented.
- Direct access to the executor is not independently prevented.
- Real-world tools may partially execute or disclose information before reporting failure.
- Structured audit logging is not yet implemented.
- No external AI agent has been integrated.
- Security properties have not been formally verified.

## 8. Planned Architecture

Future development will introduce:

- Action and policy schema validation.
- Structured audit logging and decision reasoning.
- Trusted session management.
- Enforced execution boundaries.
- REST API integration.
- Model-independent AI agent integration.
- Automated policy verification.
- Counterexample generation.
- Reproducible security benchmarks.

## 9. Project Status

VAAF is an experimental, independent security engineering project under active development.

The current implementation demonstrates deterministic authorization, stateful security enforcement and controlled execution within a simulated environment.

It is not intended for production security use.
