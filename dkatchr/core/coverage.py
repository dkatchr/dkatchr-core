"""Track what a repository inventory could establish before rows are deduplicated."""

import os
import re
from collections import defaultdict

from dkatchr.config import LOCKFILE_SOURCES
from dkatchr.parsers import manifest_handler


def _key(path, ecosystem, name):
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif ecosystem == "NuGet":
        name = name.lower()
    return os.path.dirname(path), ecosystem, name


class InventoryCoverage:
    def __init__(self):
        self.unreadable = {}
        self.unresolved = {}
        self.missing = defaultdict(set)

    def project(self, path, reason):
        handler = manifest_handler(os.path.basename(path))
        ecosystem = handler[0] if handler else "Runtime"
        self.unresolved[path] = {"path": path, "ecosystem": ecosystem, "reason": reason}

    def failed(self, path, reason):
        self.unreadable[path] = {"path": path, "reason": reason}
        self.project(path, reason)

    def parsed(self, path, issues):
        if issues.malformed:
            self.failed(path, "parse_failed")
        if issues.missing:
            self.missing[path].update(issues.missing)

    def finish(self, inventory):
        locked = {_key(r["file"], r["ecosystem"], r["package"]) for r in inventory
                  if r["version_source"] in LOCKFILE_SOURCES}
        for row in inventory:
            if (row["version_source"] == "declared" and row["version_kind"] != "exact"
                    and "depends_on" not in row):
                self.missing[row["file"]].add(row["package"])
        for path, names in self.missing.items():
            if path in self.unresolved:
                continue
            ecosystem, _ = manifest_handler(os.path.basename(path))
            if any(name is None or _key(path, ecosystem, name) not in locked for name in names):
                self.project(path, "no_resolved_version")
        return {"unreadable_manifests": [self.unreadable[k] for k in sorted(self.unreadable)],
                "unresolved_projects": [self.unresolved[k] for k in sorted(self.unresolved)]}
