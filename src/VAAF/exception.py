class VAAFError(Exception):
    """Standard Exception from VAAF library"""


class SessionNotFound(VAAFError):
    """Raised when a session ID does not exist"""

class BranchNotFoundError(VAAFError):
    """Raised when a branch ID does not exist."""


class BranchAccessDeniedError(VAAFError):
    """Raised when an agent uses a branch it does not own."""


class BranchStateError(VAAFError):
    """Raised when an operation is not allowed in the branch's (or session's) current state."""





class DecisionNotFoundError(VAAFError):
    """Raised when an outcome is reported for an unknown or already-reported decision."""