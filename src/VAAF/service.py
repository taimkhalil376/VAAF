from copy import deepcopy
from threading import Lock
from uuid import uuid4

from .audit import AuditLogger
from .exception import (
    BranchAccessDeniedError,
    BranchNotFoundError,
    BranchStateError,
    DecisionNotFoundError,
)
from .firewall import decide, process_action, record_outcome
from .models import (
    Action,
    ActionRecord,
    AgentState,
    Branch,
    BranchStatus,
    Decision,
    Decision_Reason,
    ExecutionStatus,
    PolicyDecision,
)
from .session_manager import SessionManager
from .validator import validate_policy


class FirewallService:
    def __init__(self, policy: dict, audit_logger: AuditLogger | None = None):
        if not validate_policy(policy):
            raise ValueError("Invalid security policy")
        self._policy = deepcopy(policy)
        self._session_manager = SessionManager()
        self._audit_logger = audit_logger
        self._lock = Lock()
        self._branches: dict[str,  Branch] = {}
        self._session_children: dict[str, list[str]] = {}
        self._pending: dict[str, tuple[str, str, Action]] = {}

    def create_session(self, agent_id: str) ->str:
        with self._lock:
            return self._session_manager.create_session(agent_id)

    def submit_action(self, session_id: str, action: Action, agent_id: str) -> ActionRecord:
        with self._lock:
            agent_state = self._session_manager.get_owned_session(session_id, agent_id)
            if self._open_children(self._session_children.get(session_id, [])):
                raise BranchStateError("Session is forked; act on a branch")
            agent_state.labels |= self._session_manager.get_labels(agent_id)
            try:
                return process_action(action, agent_state, self._policy, self._audit_logger)
            finally:
                self._session_manager.add_labels(agent_id, agent_state.labels)

    def close_session(self, session_id: str, agent_id: str) -> None:
        with self._lock:
            self._session_manager.get_owned_session(session_id, agent_id)
            for child in self._session_children.pop(session_id, []):
                self._remove_tree(child)
            self._drop_pending(session_id)
            self._session_manager.close_session(session_id)

    def session_labels(self, session_id: str, agent_id:str, ) -> set[str]:
        with self._lock:
            state = self._session_manager.get_owned_session(session_id, agent_id)
            return set(state.labels |self._session_manager.get_labels(agent_id))

#-------------------- branch logic -------------------

    def fork(self, parent_id: str, agent_id: str, n: int) -> list[str]:
        with self._lock:
            if not isinstance(n, int) or isinstance(n, bool) or n < 1:
                raise ValueError("n must be a positive integer")

            if self._has_pending(parent_id):
                raise BranchStateError("REPORT all outstanding outcomes before forking")

            if parent_id in self._branches:
                parent = self._owned_branch(parent_id, agent_id)
                if parent.status != BranchStatus.OPEN:
                    raise BranchStateError(f"Cannot fork a {parent.status.value} branch")
                base_labels = parent.state.labels | self._session_manager.get_labels(agent_id)
                session_id, parent_branch_id = parent.session_id, parent.branch_id
                siblings = parent.children
            else:
                state = self._session_manager.get_owned_session(parent_id, agent_id)
                siblings = self._session_children.setdefault(parent_id, [])
                if self._open_children(siblings):
                    raise BranchStateError("Session is already forked")
                base_labels = state.labels | self._session_manager.get_labels(agent_id)
                session_id, parent_branch_id = parent_id, None

            ids = []
            for _ in range(n):
                branch_id = str(uuid4())
                branch_state = AgentState(agent_id, branch_id)
                branch_state.labels |= set(base_labels)  # a copy, never shared
                self._branches[branch_id] = Branch(
                    branch_id, agent_id, session_id, parent_branch_id, branch_state
                )
                siblings.append(branch_id)
                ids.append(branch_id)

            if parent_branch_id is not None:
                self._branches[parent_branch_id].status = BranchStatus.FORKED
            return ids

    def submit_branch_action(self, branch_id: str, action: Action, agent_id: str) -> ActionRecord:
        with self._lock:
            branch = self._owned_branch(branch_id, agent_id)
            if branch.status != BranchStatus.OPEN:
                raise BranchStateError(f"Cannot act on a {branch.status.value} branch")
            branch.state.labels |= self._session_manager.get_labels(agent_id)
            record = process_action(
                action, branch.state, self._policy, self._audit_logger, in_branch=True
            )
            if record.policy_decision.decision == Decision.HOLD:
                branch.held.append(deepcopy(action))
            return record

    def commit(self, branch_id: str, agent_id: str) -> list[Action]:
        with self._lock:
            branch = self._owned_branch(branch_id, agent_id)
            if branch.status != BranchStatus.OPEN:
                raise BranchStateError(f"Cannot commit a {branch.status.value} branch")
            if self._has_pending(branch_id):
                raise BranchStateError("Report all outstanding outcomes before commiting")

            for sibling in self._siblings_list(branch):
                if sibling != branch_id:
                    self._discard_tree(sibling)
            branch.status = BranchStatus.COMMITTED

            if branch.parent_branch_id is None:
                # Into the session: labels reach the agent, held actions are released.
                state = self._session_manager.get_session(branch.session_id)
                state.labels |= branch.state.labels
                self._session_manager.add_labels(agent_id, branch.state.labels)
                released = [deepcopy(a) for a in branch.held]
                branch.held.clear()
                return released

            # Into a parent branch: labels and held actions move up one level.
            parent = self._branches[branch.parent_branch_id]
            parent.state.labels |= branch.state.labels
            parent.held.extend(branch.held)
            branch.held.clear()
            parent.status = BranchStatus.OPEN
            return []

    def held_actions(self, branch_id: str, agent_id: str) -> list[Action]:
        with self._lock:
            return [deepcopy(a) for a in self._owned_branch(branch_id, agent_id).held]

    def discard(self, branch_id: str, agent_id: str) -> None:
        with self._lock:
            branch = self._owned_branch(branch_id, agent_id)
            if branch.status in (BranchStatus.COMMITTED, BranchStatus.DISCARDED):
                raise BranchStateError(f"Cannot discard a {branch.status.value} branch")
            self._discard_tree(branch_id)
            if branch.parent_branch_id is not None:
                parent = self._branches[branch.parent_branch_id]
                if not self._open_children(parent.children):
                    parent.status = BranchStatus.OPEN

    def branch_labels(self, branch_id: str, agent_id: str) -> set[str]:
        with self._lock:
            return set(self._owned_branch(branch_id, agent_id).state.labels)

    def branch_status(self, branch_id: str, agent_id: str) -> BranchStatus:
        with self._lock:
            return self._owned_branch(branch_id, agent_id).status

    def decide_request(self, target_id: str, action: Action, agent_id: str) -> tuple[PolicyDecision, str | None]:
        """Decide for a session or branch without executing.
        ALLOW -> decision_id (caller executes, then report_outcome). HOLD -> stored on the branch."""
        with self._lock:
            state, in_branch, branch = self._target_state(target_id, agent_id)
            verdict = decide(action, state, self._policy, in_branch=in_branch)

            if verdict.decision == Decision.HOLD:
                branch.held.append(deepcopy(action))
                state.recordHistory(ActionRecord(deepcopy(action), verdict, ExecutionStatus.HELD))
                return verdict, None

            if verdict.decision == Decision.ALLOW:
                decision_id = str(uuid4())
                self._pending[decision_id] = (agent_id, target_id, deepcopy(action))
                return verdict, decision_id

            state.recordHistory(ActionRecord(deepcopy(action), verdict, ExecutionStatus.NOT_EXECUTED))
            return verdict, None

    def report_outcome(self, decision_id: str, agent_id: str, succeeded: bool) -> None:
        """Record what happened to an ALLOWed action. Each decision_id is accepted once."""
        if not isinstance(succeeded, bool):
            raise ValueError("succeeded must be a bool")
        with self._lock:
            pending = self._pending.get(decision_id)
            if pending is None:
                raise DecisionNotFoundError("Unknown or already reported decision")
            owner, target_id, action = pending
            if owner != agent_id:
                raise BranchAccessDeniedError("Decision belongs to another agent")

            state, in_branch, _ = self._target_state(target_id, agent_id)
            del self._pending[decision_id]

            status = ExecutionStatus.SUCCESS if succeeded else ExecutionStatus.FAILED
            record_outcome(action, state, self._policy, status)
            state.recordHistory(
                ActionRecord(action, PolicyDecision(Decision.ALLOW, Decision_Reason.ALLOWED_TOOL), status)
            )
            if not in_branch:
                self._session_manager.add_labels(agent_id, state.labels)

        # ---------------- helpers (call with the lock held) ----------------

    def _owned_branch(self, branch_id: str, agent_id: str) -> Branch:
        branch = self._branches.get(branch_id)
        if branch is None:
            raise BranchNotFoundError("Branch not found")
        if branch.agent_id != agent_id:
            raise BranchAccessDeniedError("Branch access denied")
        return branch

    def _open_children(self, child_ids: list[str]) -> bool:
        return any(
            self._branches[c].status in (BranchStatus.OPEN, BranchStatus.FORKED)
            for c in child_ids
        )

    def _siblings_list(self, branch: Branch) -> list[str]:
        if branch.parent_branch_id is None:
            return list(self._session_children.get(branch.session_id, []))
        return list(self._branches[branch.parent_branch_id].children)

    def _discard_tree(self, branch_id: str) -> None:
        branch = self._branches[branch_id]
        for child in branch.children:
            self._discard_tree(child)
        if branch.status in (BranchStatus.OPEN, BranchStatus.FORKED):
            branch.status = BranchStatus.DISCARDED
            branch.held.clear()
            self._drop_pending(branch_id)

    def _remove_tree(self, branch_id: str) -> None:
        self._drop_pending(branch_id)
        branch = self._branches.pop(branch_id)
        for child in branch.children:
            self._remove_tree(child)
    def _has_pending(self, target_id: str) -> bool:
        return any(target == target_id for _, target, _ in self._pending.values())

    def _drop_pending(self, target_id: str) -> None:
        for decision_id in [d for d, (_, target, _) in self._pending.items() if target == target_id]:
            del self._pending[decision_id]

    def _target_state(self, target_id: str, agent_id: str):
        """Resolve a session or branch id to (state, in_branch, branch); enforce ownership and state."""
        if target_id in self._branches:
            branch = self._owned_branch(target_id, agent_id)
            if branch.status != BranchStatus.OPEN:
                raise BranchStateError(f"Cannot act on a {branch.status.value} branch")
            branch.state.labels |= self._session_manager.get_labels(agent_id)
            return branch.state, True, branch
        state = self._session_manager.get_owned_session(target_id, agent_id)
        if self._open_children(self._session_children.get(target_id, [])):
            raise BranchStateError("Session is forked; act on a branch")
        state.labels |= self._session_manager.get_labels(agent_id)
        return state, False, None
