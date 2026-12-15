"""Shared Go module proxy path encoding."""


def escape_go_path(path: str) -> str:
    """Module-proxy case encoding: 'Azure' -> '!azure'."""
    return "".join("!" + c.lower() if c.isupper() else c for c in path)
