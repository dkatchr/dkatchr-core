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
    # A named reason may be satisfied by a lock for the same package.
    reasons: dict[str, str | None] = field(default_factory=dict)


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


def report_issue(sink, path, ecosystem, reason, *, invalid=False, missing=None):
    """Send project diagnostics to the scanner, a parser caller, or the current manifest."""
    if isinstance(sink, list):
        entry = {"path": path, "ecosystem": ecosystem, "reason": reason}
        if entry not in sink:
            sink.append(entry)
        return
    issues = ParseIssues() if sink is not None else _current.get()
    if issues is None:
        return
    issues.malformed |= invalid
    issues.reasons[reason] = missing
    if missing is not None:
        issues.missing.add(missing)
    if sink is not None:
        sink(path, issues)
