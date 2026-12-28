"""
Transitive expansion — add the packages that a repo's DIRECT dependencies pull
in, for manifests that record no lockfile.

WHY: OSV is only asked about packages the inventory names. A pom.xml, .csproj
or top-level requirements.txt names direct dependencies only, so everything
they install underneath was invisible (the evaluation's largest remaining gap:
~150 advisories on one Maven repo). Lockfile-backed projects already list the
full tree and are left alone.

Pure: inventory rows + an injected get_graph(ecosystem, package, version)
lookup (dkatchr.clients.transitive_resolver) in, new rows out. No I/O here.

Rules:
  * Roots = declared, registry-origin rows of a supported ecosystem in a
    directory WITHOUT a lockfile of that ecosystem (a resolved row from the
    same directory). Distinct (eco, package, version), capped per repo.
  * A resolved package the SAME DIRECTORY already names (any version) is not
    added: that sub-project's own pin is the installed version. Without this a
    pip-freeze file would gain a second, never-installed version of every
    pinned package — false findings. Per directory, not per repo: in a
    monorepo, one sub-project's poetry.lock says nothing about what another
    sub-project's requirements.txt or pom.xml installs.
  * Added rows: version_source "transitive", the first root's manifest as
    `file`, `depends_on` from the graph (feeds dependency-graph reachability),
    scope "dev" only when every root that reaches the package is dev-only.
    Profile-only paths carry their conditions unless a default path also
    reaches the same version.
  * Root rows with no edges get the root's direct dependencies as
    `depends_on`, so Maven/NuGet/npm manifests gain graph edges too.

What this module does NOT do: fetch anything, or decide reachability.
"""

import os
import re
from typing import Callable

from dkatchr.config import LOCKFILE_SOURCES
from dkatchr.parsers._common import merge_conditions

_EXACTISH = re.compile(r"^[0-9][0-9A-Za-z.+_-]*$")


def _norm(eco: str, name: str) -> str:
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "NuGet":
        return name.lower()
    return name


def expand_transitive(
    inventory: list[dict],
    get_graph: Callable[[str, str, str], list[dict] | None],
    supported_ecosystems: frozenset[str] | set[str],
    max_roots: int,
    on_progress: Callable[[dict], None] | None = None,
) -> list[dict]:
    """New inventory rows for the transitive packages of unlocked manifests.
    May also set `depends_on` on root rows in place (edges only, never data)."""
    locked: set[tuple[str, str]] = set()
    known: set[tuple[str, str, str, str]] = set()  # (eco, directory, name, condition)
    for row in inventory:
        eco = row.get("ecosystem", "")
        d = os.path.dirname(row.get("file", ""))
        known.add((eco, d, _norm(eco, row.get("package", "")), row.get("conditional", "")))
        if row.get("version_source") in LOCKFILE_SOURCES:
            locked.add((eco, d))

    roots: dict[tuple[str, str, str], list[dict]] = {}
    for row in inventory:
        eco = row.get("ecosystem", "")
        version = row.get("version") or ""
        if (eco not in supported_ecosystems
                or row.get("version_source") != "declared"
                or row.get("origin", "registry") != "registry"
                or (eco, os.path.dirname(row.get("file", ""))) in locked
                or not _EXACTISH.match(version)):
            continue
        roots.setdefault((eco, row["package"], version), []).append(row)

    # Spend the bounded lookup budget on default roots first.
    keys = sorted(roots, key=lambda k: (all(r.get("conditional") for r in roots[k]), k))[:max_roots]
    added: dict[tuple[str, str, str, str], dict] = {}
    selected: dict[tuple[str, str, str, str], dict] = {}
    for i, key in enumerate(keys, 1):
        eco, package, version = key
        root_rows = roots[key]
        nodes = None
        try:
            nodes = get_graph(eco, package, version)
        except Exception:  # noqa: BLE001 — a lookup failure skips only this root
            nodes = None
        if on_progress and (i % 25 == 0 or i == len(keys)):
            try:
                on_progress({"phase": "transitive_resolve", "current": i, "total": len(keys)})
            except Exception:  # noqa: BLE001 — progress must never break the work
                pass
        if not nodes:
            continue
        for r in root_rows:
            if "depends_on" not in r:
                r["depends_on"] = list(nodes[0].get("deps") or [])
        # One expansion per sub-project directory that declares this root:
        # each module installs its own tree.
        by_dir: dict[tuple[str, str], list[dict]] = {}
        for r in root_rows:
            directory = os.path.dirname(r.get("file", ""))
            by_dir.setdefault((directory, r.get("conditional", "")), []).append(r)
        for (root_dir, condition), dir_rows in by_dir.items():
            root_dev = all(r.get("scope") == "dev" for r in dir_rows)
            for node in nodes[1:]:
                name, ver = node.get("name"), node.get("version")
                if not name or not ver:
                    continue
                nk = (eco, root_dir, _norm(eco, name))
                if (*nk, "") in known or (*nk, condition) in known:
                    continue                   # this sub-project pins it itself
                # Keep first-version selection within each profile. Different
                # profiles can install different versions of the same package.
                selection = (*nk, condition)
                if selection in selected:
                    if not root_dev:
                        selected[selection].pop("scope", None)
                    continue
                row = {
                    "file":           dir_rows[0]["file"],
                    "ecosystem":      eco,
                    "package":        name,
                    "version":        ver,
                    "version_source": "transitive",
                    "version_kind":   "inferred",
                    "origin":         "registry",
                    "depends_on":     list(node.get("deps") or []),
                }
                if condition:
                    row["conditional"] = condition
                if root_dev:
                    row["scope"] = "dev"
                existing = added.setdefault((*nk, ver), row)
                selected[selection] = existing
                if existing is not row:
                    merge_conditions(existing, row)
                    if not root_dev:
                        existing.pop("scope", None)
    return list(added.values())
