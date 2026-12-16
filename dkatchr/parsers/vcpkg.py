"""Resolve vcpkg declarations against their own configuration and installed database."""

import json
import posixpath
import re
from collections import defaultdict

from dkatchr.parsers._common import declared_dependency
from dkatchr.parsers._diagnostics import collect_issues, malformed, report_issue
from dkatchr.parsers._locked import locked, mapping, sequence

_SCHEMES = ("version", "version-semver", "version-string", "version-date")
_STATUS = "vcpkg_installed/vcpkg/status"


def is_status(path):
    return path == _STATUS or path.endswith("/" + _STATUS)


def _registry(name, config, baseline):
    """The most specific package pattern selects the non-default registry."""
    if not isinstance(config, dict):
        return "unknown", None
    registry = config.get("default-registry", {"kind": "builtin", "baseline": baseline})
    matches = []
    registries = config.get("registries", [])
    if not isinstance(registries, list):
        malformed()
        return "unknown", None
    for candidate in registries:
        if not isinstance(candidate, dict) or not isinstance(candidate.get("packages"), list):
            malformed()
            return "unknown", None
        for pattern in candidate["packages"]:
            if not isinstance(pattern, str) or not re.fullmatch(r"[a-z0-9-]*\*|[a-z0-9-]+", pattern):
                malformed()
                return "unknown", None
            if pattern == name:
                matches.append((len(name) + 1, candidate))
            elif pattern.endswith("*") and name.startswith(pattern[:-1]):
                matches.append((len(pattern) - 1, candidate))
    if matches:
        registry = max(matches, key=lambda item: item[0])[1]
    if not isinstance(registry, dict):
        return "unknown", None
    kind = registry.get("kind")
    if not isinstance(kind, str):
        malformed()
        return "unknown", None
    origin = {"builtin": "registry", "git": "git", "filesystem": "path"}.get(kind, "unknown")
    repo = registry.get("repository")
    if (kind == "git" and isinstance(repo, str)
            and repo.rstrip("/").removesuffix(".git") == "https://github.com/microsoft/vcpkg"):
        origin = "registry"
    # An overlay can shadow any port. Its contents aren't in this manifest.
    if config.get("overlay-ports"):
        origin = "unknown"
    return origin, registry.get("baseline", baseline) if kind == "builtin" else registry.get("baseline")


def _port_version(spec):
    values = [spec[key] for key in _SCHEMES if key in spec]
    if len(values) == 1 and isinstance(values[0], str):
        return values[0]
    malformed()
    return ""


def _manifest(doc, config):
    overrides = {}
    for spec in sequence(doc.get("overrides", [])):
        if isinstance(spec, dict) and isinstance(spec.get("name"), str):
            version = _port_version(spec)
            revision = spec.get("port-version", 0)
            if type(revision) is int and revision > 0:
                version += f"#{revision}"
            overrides[spec["name"]] = version
        else:
            malformed()
    groups = [doc, *mapping(doc.get("features", {})).values()]
    rows = []
    for group in groups:
        for dep in sequence(mapping(group).get("dependencies", [])):
            fields = dep if isinstance(dep, dict) else {"name": dep}
            name = fields.get("name")
            if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
                malformed()
                continue
            value = overrides.get(name, fields.get("version>=", ""))
            if not isinstance(value, str):
                malformed()
                continue
            minimum = re.sub(r"#\d+$", "", value)
            requirement = ("=" if name in overrides else ">=") + value if value else ""
            row = declared_dependency(name, requirement, minimum, exact=False)
            row["direct"] = True
            row["origin"], baseline = _registry(name, config, doc.get("builtin-baseline"))
            if isinstance(baseline, str) and re.fullmatch(r"[a-fA-F0-9]{40}", baseline):
                row["registry_baseline"] = baseline
            rows.append(row)
    return rows


def from_manifest(text):
    doc = json.loads(text)
    return _manifest(doc, doc.get("vcpkg-configuration", {}))


def _installed(text):
    rows = {}
    edges = {}
    incomplete = set()
    for paragraph in re.split(r"\n\s*\n", text.strip()):
        if not paragraph:
            continue
        fields = {}
        key = None
        for line in paragraph.splitlines():
            if key and line.startswith((" ", "\t")):
                fields[key] += " " + line.strip()
                continue
            key, sep, value = line.partition(":")
            if not sep:
                malformed()
            fields[key] = value.strip()
        if "Status" not in fields:
            malformed()
        if fields.get("Status") != "install ok installed":
            continue
        name = fields.get("Package")
        key = name, fields.get("Architecture")
        children = edges.setdefault(key, set())
        for spec in filter(None, map(str.strip, fields.get("Depends", "").split(","))):
            match = re.fullmatch(r"([a-z0-9-]+)(?::[a-z0-9-]+)?", spec)
            if match:
                children.add(match[1])
            else:
                malformed()
                incomplete.add(key)
        if "Feature" not in fields:
            version, _, suffix = fields.get("Version", "").partition("#")
            row = locked(name, version)
            if row:
                revision = fields.get("Port-Version", suffix)
                if revision:
                    if revision.isascii() and revision.isdecimal() and len(revision) <= 10:
                        row["port_version"] = int(revision)
                    else:
                        malformed()
                rows[key] = row
    for key, children in edges.items():
        if key not in rows:
            malformed()
        elif key not in incomplete:
            rows[key]["depends_on"] = sorted(children - {key[0]})
    return list(rows.values())


def _read_object(files, path, issues):
    if path not in files:
        return {}
    try:
        value = json.loads(files[path])
        if isinstance(value, dict):
            return value
    except ValueError:
        pass
    with collect_issues() as diag:
        malformed()
    issues(path, diag)
    return None


def resolve_project(files, issues):
    directories = {path[:-len(_STATUS)].rstrip("/") if is_status(path) else posixpath.dirname(path)
                   for path in files}
    result = {}
    for directory in sorted(directories):
        manifest = posixpath.join(directory, "vcpkg.json")
        config_path = posixpath.join(directory, "vcpkg-configuration.json")
        status = posixpath.join(directory, _STATUS)
        doc = _read_object(files, manifest, issues)
        config = doc.get("vcpkg-configuration", {}) if doc is not None else None
        if config_path in files:
            config = _read_object(files, config_path, issues)
            if doc and "vcpkg-configuration" in doc:
                config = None
                report_issue(issues, manifest, "vcpkg", "conflicting_registry_configuration")

        declarations = defaultdict(list)
        if doc is not None and manifest in files:
            with collect_issues() as diag:
                for row in _manifest(doc, config):
                    declarations[row["package"]].append(row)
            issues(manifest, diag)

        if status in files:
            with collect_issues() as diag:
                installed = _installed(files[status])
                for row in installed:
                    name = row["package"]
                    row["origin"], baseline = _registry(name, config, (doc or {}).get("builtin-baseline"))
                    if isinstance(baseline, str) and re.fullmatch(r"[a-fA-F0-9]{40}", baseline):
                        row["registry_baseline"] = baseline
                    if name in declarations:
                        row["direct"] = True
            result[status] = installed
            issues(status, diag)
            for row in installed:
                declarations.pop(row["package"], None)
        if manifest in files:
            result[manifest] = [row for group in declarations.values() for row in group]
    return result
