"""Helpers shared across manifest parsers. Keep this small."""

import re

from dkatchr.parsers._diagnostics import malformed

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

# Strip semver/range operators and bracket prefixes used by various ecosystems
# (npm/yarn ^~, ruby ~>, NuGet/Maven ranges, Go v-prefix).
_RANGE_PREFIX = re.compile(r"^[\^~>=<*v\[\(\s]+")


def clean_declared_version(v: str) -> str:
    """Strip range operators, take first token, strip trailing range punctuation."""
    if not isinstance(v, str):
        return ""
    cleaned = _RANGE_PREFIX.sub("", v.strip())
    parts = cleaned.split()
    cleaned = parts[0] if parts else cleaned
    return cleaned.rstrip(",)]")


def strip_xml_namespace(tag: str) -> str:
    """{namespace}localname → localname"""
    return tag.split("}", 1)[-1] if "}" in tag else tag


def declared_dependency(name: str, requirement: str, version: str, *, exact: bool) -> dict:
    return {"package": name, "version": version, "version_source": "declared",
            "requirement": requirement, "version_kind": "exact" if exact else "declared_minimum"}


def mark_dev_closure(rows: list[dict], runtime: set[str], dev: set[str]) -> None:
    """A package is dev-only if dev roots reach it and no runtime root does."""
    graph: dict[str, set[str]] = {}
    for row in rows:
        graph.setdefault(row["package"], set()).update(row.get("depends_on", ()))

    def closure(roots):
        seen = set(roots)
        pending = list(roots)
        while pending:
            children = graph.get(pending.pop(), set()) - seen
            seen.update(children)
            pending.extend(children)
        return seen

    dev_only = closure(dev) - closure(runtime)
    for row in rows:
        if row["package"] in dev_only:
            row["scope"] = "dev"


def toml_packages(text: str, key: str) -> list[dict]:
    """Read a legacy TOML lock, preserving its list API on malformed input."""
    try:
        entries = tomllib.loads(text)[key]
    except (ValueError, KeyError):
        return malformed()
    if not isinstance(entries, list):
        return malformed()
    packages = []
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) and isinstance(entry.get("version"), str):
            packages.append(entry)
        else:
            malformed()
    return packages
