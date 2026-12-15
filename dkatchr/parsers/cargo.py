"""Cargo package declarations and locked crate versions."""

import re

from dkatchr.parsers._diagnostics import unresolved
from dkatchr.parsers._common import clean_declared_version, declared_dependency, toml_packages, tomllib


def from_cargo_lock(text: str) -> list[dict]:
    deps = []
    for pkg in toml_packages(text, "package"):
        row = {"package": pkg["name"], "version": pkg["version"], "version_source": "resolved",
               "version_kind": "exact", "depends_on": [s.split()[0] for s in pkg.get("dependencies", [])]}
        source = pkg.get("source")
        if source:
            protocol, _, url = source.partition("+")
            if protocol not in ("registry", "sparse"):
                row["origin"] = "git" if protocol == "git" else "unknown"
            if url:
                row["resolved_url"] = url
        else:
            row["origin"] = "path"
        deps.append(row)
    return deps


def from_cargo_toml(text: str) -> list[dict]:
    """Registry versions use Cargo's implicit caret unless prefixed with '='."""
    doc = tomllib.loads(text)
    rows = []
    for target in [doc, *doc.get("target", {}).values()]:
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            for alias, spec in target.get(section, {}).items():
                fields = spec if isinstance(spec, dict) else {"version": spec}
                name = fields.get("package", alias)
                requirement = fields.get("version", "")
                origin = "registry"
                if fields.get("workspace"):
                    origin = "workspace"
                elif "path" in fields:
                    origin = "path"
                elif "git" in fields:
                    origin = "git"
                version = clean_declared_version(requirement.split(",")[0])
                if not version:
                    unresolved(name)
                    version = fields.get("git") or fields.get("path")
                    if not version:
                        continue
                exact = bool(re.fullmatch(r"=\s*\d+\.\d+\.\d+(?:[-+][\w.+-]+)?", requirement))
                row = declared_dependency(name, requirement, version, exact=exact)
                row["origin"] = origin
                if section == "dev-dependencies":
                    row["scope"] = "dev"
                rows.append(row)
    return rows
