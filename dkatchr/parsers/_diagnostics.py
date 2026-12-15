"""Optional per-manifest diagnostics for the list-returning parser API."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field


@dataclass
class ParseIssues:
    malformed: bool = False
    # Names let a sibling lockfile account for unversioned declarations.
    # None means the declaration could not even be named.
    missing: set[str | None] = field(default_factory=set)


_current: ContextVar[ParseIssues | None] = ContextVar("manifest_issues", default=None)


@contextmanager
def collect_issues():
    issues = ParseIssues()
    token = _current.set(issues)
    try:
        yield issues
    finally:
        _current.reset(token)


def malformed() -> list:
    issues = _current.get()
    if issues is not None:
        issues.malformed = True
    return []


def unresolved(name: str | None = None) -> None:
    issues = _current.get()
    if issues is not None:
        issues.missing.add(name)
