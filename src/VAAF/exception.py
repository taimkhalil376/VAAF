class VAAFError(Exception):
    """Standard Exception from VAAF library"""












class SessionNotFound(VAAFError):
    """Raised when a session ID does not exist"""