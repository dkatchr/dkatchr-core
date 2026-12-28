"""Helpers shared across manifest parsers. Keep this small."""

import re
from pathlib import PurePosixPath

from dkatchr.config import BUILD_PROPERTY_MAX_LENGTH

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


def merge_conditions(kept: dict, other: dict) -> None:
    """A package version is conditional only if every path to it is."""
    if not other.get("conditional"):
        kept.pop("conditional", None)
    elif kept.get("conditional"):
        paths = set(kept["conditional"].split(" | ")) | set(other["conditional"].split(" | "))
        kept["conditional"] = " | ".join(sorted(paths))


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


def ancestors(path):
    """Directories containing a repo-relative POSIX path, nearest first."""
    for parent in PurePosixPath(path).parents:
        yield "" if str(parent) == "." else str(parent)


def declared_version(value):
    """Return a literal or an inclusive lower bound from a Maven/NuGet range."""
    if not isinstance(value, str):
        return ""
    if value.startswith("["):
        match = re.fullmatch(r"\[([^,()\[\]]+)(?:\]|,[^,()\[\]]*[)\]])", value)
        if not match:
            return ""
        value = match.group(1).strip()
    return value if re.fullmatch(r"[A-Za-z0-9_][\w.+-]*", value) else ""


def substitute_properties(pattern, value, lookup):
    """Bound interpolation before allocating repeated property values."""
    size = len(value)
    if size > BUILD_PROPERTY_MAX_LENGTH:
        return value

    def replace(match):
        nonlocal size
        replacement = lookup(match)
        size += len(replacement) - len(match[0])
        if size > BUILD_PROPERTY_MAX_LENGTH:
            raise OverflowError
        return replacement

    try:
        return pattern.sub(replace, value)
    except OverflowError:
        return value
