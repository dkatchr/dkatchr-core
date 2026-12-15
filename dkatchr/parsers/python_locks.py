"""Exact inventories from uv, PDM and the standardized pylock format."""

import re

from dkatchr.parsers._common import mark_dev_closure, tomllib
from dkatchr.parsers._diagnostics import malformed, unresolved


def _row(pkg, origin, url=None, revision=None):
    name, version = pkg.get("name"), pkg.get("version") or revision
    if not isinstance(name, str) or not name:
        malformed()
        return None
    if not isinstance(version, str) or not version:
        # A different entry for the same name may target another environment.
        unresolved()
        return None
    row = {"package": name, "version": version, "version_source": "lockfile",
           "version_kind": "exact", "origin": origin}
    if url:
        row["resolved_url"] = url
    return row


def _packages(data, key):
    packages = data[key]
    if not isinstance(packages, list):
        raise ValueError("Invalid lockfile package table")
    return packages


def _names(entries):
    return {entry["name"] for entry in entries}


def from_uv_lock(text: str) -> list[dict]:
    rows = []
    runtime, dev = set(), set()
    data = tomllib.loads(text)
    if data.get("version", 1) != 1:
        return malformed()
    manifest = data.get("manifest", {})
    runtime.update(_names(manifest.get("requirements", [])))
    for group in manifest.get("dependency-groups", {}).values():
        dev.update(_names(group))
    dev_edges_by_row = []
    for pkg in _packages(data, "package"):
        source = pkg["source"]
        if "registry" in source:
            origin, url = "registry", source["registry"]
        elif "git" in source:
            origin, url = "git", source["git"]
        elif "url" in source:
            origin, url = "url", source["url"]
        elif any(key in source for key in ("directory", "editable", "virtual", "path")):
            origin, url = "path", None
        else:
            origin, url = "unknown", None
            unresolved()
        edges = _names(pkg.get("dependencies", []))
        for group in pkg.get("optional-dependencies", {}).values():
            edges.update(_names(group))
        if origin == "path":
            runtime.add(pkg["name"])
            runtime.update(edges)
        dev_edges = set()
        for group in pkg.get("dev-dependencies", {}).values():
            dev_edges.update(_names(group))
        dev.update(dev_edges)
        row = _row(pkg, origin, url)
        if row:
            row["depends_on"] = sorted(edges)
            rows.append(row)
        # Keep dev edges for reachability, after computing dev-only scope.
        if dev_edges and row:
            dev_edges_by_row.append((row, dev_edges))
    mark_dev_closure(rows, runtime, dev)
    for row, dev_edges in dev_edges_by_row:
        row["depends_on"] = sorted(set(row["depends_on"]) | dev_edges)
    return rows


def _artifact_url(artifacts):
    return next((entry["url"] for entry in artifacts if entry.get("url")), None)


def from_pdm_lock(text: str) -> list[dict]:
    rows = []
    for pkg in _packages(tomllib.loads(text), "package"):
        origin, url = "registry", _artifact_url(pkg.get("files", []))
        for vcs in ("git", "hg", "svn", "bzr"):
            if vcs in pkg:
                origin, url = ("git" if vcs == "git" else "vcs"), pkg[vcs]
                break
        else:
            if "path" in pkg:
                origin, url = "path", None
            elif "url" in pkg:
                origin, url = "url", pkg["url"]
        row = _row(pkg, origin, url)
        if row:
            edges = set()
            for requirement in pkg.get("dependencies", []):
                match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", requirement.strip())
                if match:
                    edges.add(match.group())
                else:
                    malformed()
            row["depends_on"] = sorted(edges)
            if pkg.get("groups") == ["dev"]:
                row["scope"] = "dev"
            rows.append(row)
    return rows


def from_pylock(text: str) -> list[dict]:
    rows = []
    data = tomllib.loads(text)
    if str(data.get("lock-version", "1.0")).split(".")[0] != "1":
        return malformed()
    for pkg in _packages(data, "packages"):
        revision = None
        origin, url = "registry", pkg.get("index")
        if "vcs" in pkg:
            vcs = pkg["vcs"]
            origin = "git" if vcs["type"] == "git" else "vcs"
            url = vcs.get("url")
            revision = vcs.get("commit-id")
        elif "directory" in pkg:
            origin, url = "path", None
        elif "archive" in pkg:
            url = pkg["archive"].get("url")
            origin = "url" if url else "path"
        elif not url:
            url = _artifact_url([pkg.get("sdist", {}), *pkg.get("wheels", [])])
        row = _row(pkg, origin, url, revision)
        if row:
            # PEP 751 makes dependency edges optional. Omitting them does
            # not establish that the locked package is a leaf.
            if "dependencies" in pkg:
                row["depends_on"] = sorted(_names(pkg["dependencies"]))
            if re.fullmatch(r"""\s*(['"])dev\1\s+in\s+dependency_groups\s*""", pkg.get("marker", "")):
                row["scope"] = "dev"
            rows.append(row)
    return rows
