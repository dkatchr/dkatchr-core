"""CocoaPods records selected subspecs, their edges, and the Podfile roots."""

import re

from dkatchr.parsers._diagnostics import malformed
from dkatchr.parsers._locked import locked, mapping, sequence, yaml_lock

_SPEC = re.compile(r"([\w.+-]+(?:/[\w.+-]+)*)(?:\s+\(([^()]*)\))?(!)?$")


def _spec(value):
    return _SPEC.fullmatch(value) if isinstance(value, str) else None


def from_podfile_lock(text):
    doc = yaml_lock(text)
    roots = set()
    for raw in sequence(doc.get("DEPENDENCIES", [])):
        # External roots may include a source description in parentheses.
        match = _spec(raw)
        if match:
            roots.add(match[1].split("/")[0])
        else:
            malformed()
    sources = {}
    for repo, names in mapping(doc.get("SPEC REPOS", {})).items():
        if not isinstance(repo, str):
            malformed()
            continue
        public = repo.rstrip("/").lower().removesuffix(".git") in (
            "trunk", "https://cdn.cocoapods.org", "https://github.com/cocoapods/specs")
        for name in sequence(names):
            if isinstance(name, str):
                sources[name] = "registry" if public else "url"
            else:
                malformed()
    for name, data in mapping(doc.get("EXTERNAL SOURCES", {})).items():
        data = mapping(data)
        sources[name] = "path" if ":path" in data else "git" if ":git" in data else "url"
    rows = []
    for item in sequence(doc.get("PODS")):
        children = []
        if isinstance(item, dict) and len(item) == 1:
            item, children = next(iter(item.items()))
        match = _spec(item)
        if not match:
            malformed()
            continue
        name = match[1].split("/")[0]
        row = locked(name, match[2], origin=sources.get(name, "unknown"))
        if row:
            if name in roots:
                row["direct"] = True
            edges = [_spec(raw) for raw in sequence(children)]
            if all(edges) and isinstance(children, list):
                row["depends_on"] = sorted({e[1].split("/")[0] for e in edges} - {name})
            else:
                malformed()
            rows.append(row)
    return rows
