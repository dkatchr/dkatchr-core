"""Track what a repository inventory could establish before rows are deduplicated."""

import os
import re
from collections import defaultdict

from dkatchr.config import LOCKFILE_SOURCES
from dkatchr.parsers import manifest_handler, project_ecosystem, project_format
from dkatchr.parsers._common import ancestors


def _key(path, ecosystem, name):
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif ecosystem == "NuGet":
        name = name.lower()
    return os.path.dirname(path), ecosystem, name


class InventoryCoverage:
    def __init__(self):
        self.empty: set[str] = set()
        self.unreadable = {}
        self.unresolved = {}
        self.missing = defaultdict(dict)

    def check_package_locks(self, tree):
        # A project marker can establish a coverage gap from filenames alone.
        # A lock in another application in a monorepo cannot close that gap.
        markers = {
            "Package.swift": ("SwiftURL", "Package.resolved"),
            "Podfile": ("CocoaPods", "Podfile.lock"),
            "pubspec.yaml": ("Pub", "pubspec.lock"),
            "conanfile.py": ("ConanCenter", "conan.lock"),
            "conanfile.txt": ("ConanCenter", "conan.lock"),
            "mix.exs": ("Hex", "mix.lock"),
            "stack.yaml": ("Hackage", "stack.yaml.lock"),
            "cabal.project": ("Hackage", "cabal.project.freeze"),
        }
        paths = {n["path"] for n in tree if n.get("type") == "blob" and n.get("path")}
        for path in paths:
            directory, name = os.path.split(path)
            if name in markers:
                ecosystem, lock = markers[name]
            elif name.endswith(".cabal"):
                # cabal can build a single package without a cabal.project file.
                # For an enclosing explicit build project, diagnose its own marker.
                if any(os.path.join(parent, build) in paths for parent in ancestors(path)
                       for build in ("cabal.project", "cabal.project.freeze", "stack.yaml", "stack.yaml.lock")):
                    continue
                ecosystem, lock = "Hackage", "cabal.project.freeze"
            elif name == "activate.R" and os.path.basename(directory) == "renv":
                ecosystem, lock = "CRAN", "renv.lock"
                directory = os.path.dirname(directory)
            else:
                continue
            if os.path.join(directory, lock) not in paths:
                self.project(path, "missing_lockfile", ecosystem)

    def project(self, path, reason, ecosystem=None):
        handler = manifest_handler(os.path.basename(path))
        if ecosystem is None:
            ecosystem = handler[0] if handler else project_ecosystem(project_format(path)) or "Runtime"
        self.unresolved[path, reason] = {"path": path, "ecosystem": ecosystem, "reason": reason}

    def failed(self, path, reason):
        self.unreadable[path] = {"path": path, "reason": reason}
        self.project(path, reason)

    def parsed(self, path, issues):
        if self.unreadable.get(path, {}).get("reason") == "fetch_failed":
            return
        if issues.malformed:
            self.failed(path, "parse_failed")
            return
        for name in issues.missing:
            self.missing[path].setdefault(name, "no_resolved_version")
        for reason, name in issues.reasons.items():
            if name is None:
                self.project(path, reason)
            else:
                self.missing[path][name] = reason

    def finish(self, inventory):
        locked = {_key(r["file"], r["ecosystem"], r["package"]) for r in inventory
                  if r["version_source"] in LOCKFILE_SOURCES}
        for row in inventory:
            if row["ecosystem"] == "Go" and row.get("origin") in ("path", "workspace"):
                # The replacement identifies a local source tree with no registry version.
                continue
            if (row["version_source"] == "declared" and row["version_kind"] != "exact"
                    and "depends_on" not in row):
                # An emitted Gradle declaration already failed the configuration-specific
                # lock check. A sibling test lock cannot pin an unlocked runtime dependency.
                if row.get("configurations"):
                    self.project(row["file"], "no_resolved_version")
                else:
                    self.missing[row["file"]].setdefault(row["package"], "no_resolved_version")
        for path, names in self.missing.items():
            if path in self.unreadable:
                continue
            handler = manifest_handler(os.path.basename(path))
            ecosystem = handler[0] if handler else project_ecosystem(project_format(path))
            for name, reason in names.items():
                if name is None or _key(path, ecosystem, name) not in locked:
                    self.project(path, reason)
        return {"empty_manifests": sorted(self.empty),
                "unreadable_manifests": [self.unreadable[k] for k in sorted(self.unreadable)],
                "unresolved_projects": [self.unresolved[key] for key in sorted(self.unresolved)]}
