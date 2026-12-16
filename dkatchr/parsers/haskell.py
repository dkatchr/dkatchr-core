"""Cabal solver constraints and Stack's completed Pantry locations."""

import re

from dkatchr.parsers._common import declared_dependency
from dkatchr.parsers._diagnostics import malformed, report_issue, unresolved
from dkatchr.parsers._locked import locked, mapping, sequence, yaml_lock


def from_cabal_freeze(text):
    fields = {}
    field = None
    for line in text.splitlines():
        line = line.split("--", 1)[0].rstrip()
        if not line.strip():
            continue
        header = re.match(r"^([\w-]+)\s*:(.*)", line)
        if header:
            field = header[1].lower()
            parts = fields.setdefault(field, [])
            if parts:
                parts.append(",")
            parts.append(header[2].strip())
        elif field and line[0].isspace():
            fields[field].append(line.strip())
        else:
            malformed()
            field = None
    if not fields:
        return malformed()

    # A custom active repository can provide packages with identical names.
    # A freeze records the solver selection but does not identify its supplier.
    repositories = " ".join(fields.get("active-repositories", ()))
    public = all(re.fullmatch(r"hackage\.haskell\.org(?::(?:merge|override))?", repo.strip())
                 for repo in repositories.split(",")) if "active-repositories" in fields else True
    constraints = " ".join(fields.get("constraints", ()))
    rows = []
    for constraint in constraints.split(","):
        constraint = constraint.strip()
        if not constraint:
            continue
        match = re.fullmatch(r"([\w.-]+)(?:\s+|(?=[<>=^]))(.+)", constraint)
        if not match:
            unresolved()
            continue
        name = match[1].rsplit(".", 1)[-1]
        requirement = match[2].strip()
        exact = re.fullmatch(r"==\s*(\d+(?:\.\d+)*)", requirement)
        if exact:
            rows.append(locked(name, exact[1]))
        elif re.fullmatch(r"[+-][\w-]+(?:\s+[+-][\w-]+)*", requirement):
            continue
        else:
            lower = re.fullmatch(r">=\s*(\d+(?:\.\d+)*)(?:\s*&&\s*<=?\s*[\d.]+)?", requirement)
            rows.append(declared_dependency(name, requirement, lower[1] if lower else "", exact=False))
    if not public:
        for row in rows:
            row["origin"] = "unknown"
    return rows


def from_stack_lock(text):
    doc = yaml_lock(text)
    if "packages" not in doc and "snapshots" not in doc:
        return malformed()
    rows = []
    if sequence(doc.get("snapshots", [])):
        # A snapshot URL/hash pins the snapshot, but does not enumerate its packages.
        report_issue(None, "", "Hackage", "stack_snapshot_packages_unavailable")
    for entry in sequence(doc.get("packages", [])):
        completed = mapping(mapping(entry).get("completed"))
        if "hackage" in completed:
            match = re.fullmatch(r"([\w-]+)-(\d+(?:\.\d+)*)(?:@(?:sha256:[0-9a-fA-F]{64}(?:,\d+)?|rev:\d+))?",
                                 str(completed["hackage"]))
            if not match:
                malformed()
                continue
            row = locked(match[1], match[2])
        else:
            origin = "git" if "git" in completed else "url" if "url" in completed else "unknown"
            row = locked(completed.get("name"), completed.get("version"), origin=origin)
        if row:
            rows.append(row)
    return rows
