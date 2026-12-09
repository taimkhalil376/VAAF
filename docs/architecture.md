# VAAF — System Architecture

## 1. Overview

VAAF is a deterministic security framework designed to evaluate and eventually enforce authorization policies for autonomous AI agents.

The architecture separates AI-generated action requests from trusted security decisions, reducing reliance on probabilistic model behaviour.

## 2. Current Architecture

```mermaid
flowchart TD
    A[Incoming Action] --> B[Policy Engine]
    P[JSON Security Policy] --> B
    S[Agent Security State] --> B
    B --> D{Decision}
    D --> E[ALLOW]
    D --> F[DENY]
    D --> G[REQUIRE_APPROVAL]
    D --> H[Record Decision]
    H --> S
```

## 3. Core Components

| Component | Responsibility |
|---|---|
| `models.py` | Defines actions, decisions and agent security state. |
| `policy_engine.py` | Evaluates deterministic and stateful security policies. |
| `default.json` | Defines configurable authorization rules and sensitive arguments. |
| `test_policy_engine.py` | Verifies policy evaluation and stateful security behaviour. |

## 4. Design Decisions

### Deterministic Authorization

Security decisions are evaluated independently of the AI model. Identical actions, policies and security states produce identical authorization decisions.

### Default-Deny Enforcement

Actions without explicit authorization are denied.

### Stateful Policy Evaluation

The policy engine considers previous authorized sensitive actions when evaluating subsequent requests.

### Selective Restrictions

Only configured tools are restricted following authorized sensitive access, allowing unrelated permitted operations to continue.

### Session-Level Sensitivity Tracking

A boolean sensitivity flag replaces repeated traversal of the action history.

This reduces the complexity of checking previous sensitive access from O(n) to O(1), relative to the number of historical actions.

## 5. Current Limitations

- Authorization is not yet separated from successful execution.
- Sensitive argument detection relies on exact value matching.
- Security state is maintained in memory.
- Input and policy validation are incomplete.
- Tool execution is not yet enforced through an isolated executor.
- Security properties have not been formally verified.

## 6. Planned Architecture

Future development will introduce:

- Trusted tool execution.
- Execution status tracking.
- Structured audit logging.
- Input and policy validation.
- REST API integration.
- Model-independent AI agent integration.
- Automated policy verification and counterexample generation.

## 7. Project Status

This architecture describes an experimental research prototype under active development. It is not intended for production security use.
