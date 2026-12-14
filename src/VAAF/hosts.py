_FORBIDDEN = set("/:@*?#[]\\,")


def is_plain_host(value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if any(ch.isspace() for ch in value):
        return False
    if any(ch in _FORBIDDEN for ch in value) or value.endswith("."):
        return False
    return True