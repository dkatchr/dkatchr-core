"""NuGet: *.csproj/*.fsproj/*.vbproj (PackageReference), packages.config (legacy), packages.lock.json."""

import json
from collections import defaultdict
import posixpath
import re
import xml.etree.ElementTree as ET

from dkatchr.config import BUILD_MODEL_MAX_DEPTH
from dkatchr.parsers._common import ancestors, declared_dependency, declared_version, strip_xml_namespace, substitute_properties
from dkatchr.parsers._diagnostics import malformed, report_issue


_PROPERTY = re.compile(r"\$\(([\w.-]+)\)")


def from_csproj(text: str) -> list[dict]:
    return resolve_nuget_project({"app.csproj": text})["app.csproj"]


def from_packages_config(text: str) -> list[dict]:
    """Legacy NuGet: <package id="X" version="Y" /> in packages.config."""
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError, LookupError):
        return malformed()
    deps = []
    for elem in root.iter():
        if strip_xml_namespace(elem.tag) != "package":
            continue
        name = elem.get("id")
        ver  = elem.get("version")
        if name and ver:
            deps.append({"package": name, "version": ver, "version_source": "declared", "version_kind": "exact"})
    return deps


def from_packages_lock_json(text: str) -> list[dict]:
    """packages.lock.json — resolved versions per target framework."""
    try:
        data = json.loads(text)
        return _lock_graph(data)
    except (TypeError, ValueError, RecursionError):
        return malformed()


def _lock_graph(data):
    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), dict):
        raise ValueError("Invalid NuGet lock graph")
    graph = defaultdict(set)
    for framework in data["dependencies"].values():
        if not isinstance(framework, dict):
            raise ValueError("Invalid NuGet lock framework")
        for name, meta in framework.items():
            if not isinstance(meta, dict):
                raise ValueError("Invalid NuGet lock entry")
            if str(meta.get("type", "")).lower() == "project":
                continue
            version = meta.get("resolved")
            if not name or not isinstance(version, str) or not version:
                raise ValueError("Missing resolved NuGet version")
            dependencies = meta.get("dependencies", {})
            if not isinstance(dependencies, dict):
                raise ValueError("Invalid NuGet lock dependencies")
            graph[name, version].update(dependencies)
    return [_resolved(name, version, edges) for (name, version), edges in graph.items()]


def _resolved(name, version, edges):
    row = {"package": name, "version": version, "version_source": "resolved", "version_kind": "exact"}
    if edges is not None:
        row["depends_on"] = sorted(edges)
    return row


def _library_graph(data):
    """Both assets and runtime manifests key library and target entries by Name/Version."""
    libraries = data.get("libraries", {})
    targets = data.get("targets", {})
    if not isinstance(libraries, dict) or not isinstance(targets, dict):
        raise ValueError("Invalid NuGet graph")
    types = {key: meta.get("type") for key, meta in libraries.items() if isinstance(meta, dict)}
    edges = defaultdict(set)
    for target in targets.values():
        if not isinstance(target, dict):
            raise ValueError("Invalid NuGet target")
        for key, meta in target.items():
            if not isinstance(meta, dict):
                raise ValueError("Invalid NuGet target library")
            types.setdefault(key, meta.get("type"))
            depends = meta.get("dependencies", {})
            if not isinstance(depends, dict):
                raise ValueError("Invalid NuGet target dependencies")
            edges[key].update(depends)
    rows = []
    for key, kind in types.items():
        if kind == "package" and "/" in key:
            name, version = key.rsplit("/", 1)
            if name and version:
                rows.append(_resolved(name, version, edges.get(key)))
    return rows


def from_deps_json(text: str) -> list[dict]:
    """Read exact NuGet packages from a runtime dependency manifest."""
    try:
        data = json.loads(text)
        if not isinstance(data, dict) or "libraries" not in data:
            return malformed()
        return _library_graph(data)
    except (ValueError, RecursionError):
        return malformed()


def _project_declarations(path, files, issues):
    props, central, references, items = {}, {}, {}, []
    visited = set()

    def issue(reason):
        report_issue(issues, path, "NuGet", reason)

    def expand(value):
        return substitute_properties(_PROPERTY, value, lambda m: props.get(m[1].lower(), m[0]))

    def visit(source, stack=frozenset(), conditional_import=False):
        if source in stack or len(stack) >= BUILD_MODEL_MAX_DEPTH:
            issue("MSBuild import cycle or depth limit")
            return
        if source in visited and not conditional_import:
            return
        if not conditional_import:
            visited.add(source)
        try:
            root = ET.fromstring(files[source])
        except (ET.ParseError, KeyError, ValueError, LookupError):
            report_issue(issues, source, "NuGet", "Invalid MSBuild project or import", invalid=True)
            if source != path:
                issue("MSBuild project or import unavailable")
            return
        directory = posixpath.dirname(source)

        def local_path(value):
            value = re.sub(r"\$\(MSBuildThisFileDirectory\)", "./", value, flags=re.I)
            return posixpath.normpath(posixpath.join(directory, expand(value).replace("\\", "/")))

        def walk(elem, conditional=False):
            tag = strip_xml_namespace(elem.tag).lower()
            attrs = {k.lower(): v for k, v in elem.attrib.items()}
            condition = attrs.get("condition", "").strip()
            exists = re.fullmatch(r"""Exists\(\s*['"]([^'"]+)['"]\s*\)""", condition, re.I)
            if exists:
                candidate = local_path(exists[1])
                if candidate not in files:
                    if "$" not in candidate and candidate.endswith((".props", ".targets")):
                        return
                    conditional = True
            elif condition:
                conditional = True
            if tag in ("project", "importgroup", "itemgroup", "choose", "when", "otherwise"):
                for child in elem:
                    walk(child, conditional or tag == "choose")
            elif tag == "propertygroup":
                for child in elem:
                    key = strip_xml_namespace(child.tag).lower()
                    value = (child.text or "").strip()
                    props[key] = "$(" + key + ")" if conditional or child.get("Condition") else expand(value)
            elif tag == "import":
                raw = attrs.get("project", "").replace("\\", "/")
                raw = re.sub(r"\$\(MSBuildThisFileDirectory\)", "./", raw, flags=re.I)
                target = posixpath.normpath(posixpath.join(directory, expand(raw)))
                # The standard explicit import of the next Directory.Packages.props.
                above = re.fullmatch(r"""\$\(\[MSBuild\]::GetPathOfFileAbove\(\s*['"]([\w.-]+)['"]\s*,\s*['"](\.[./]*)['"]\s*\)\)""", raw, re.I)
                if above:
                    start = posixpath.normpath(posixpath.join(directory, above[2], "_"))
                    target = next((posixpath.join(d, above[1]) for d in ancestors(start)
                                   if posixpath.join(d, above[1]) in files), "")
                if target not in files:
                    issue("Unresolved MSBuild import")
                else:
                    visit(target, stack | {source}, conditional)
            elif tag in ("packagereference", "packageversion"):
                for child in elem:
                    key = strip_xml_namespace(child.tag).lower()
                    attrs[key] = "" if child.get("Condition") else (child.text or "").strip()
                    conditional |= bool(child.get("Condition"))
                items.append((tag, attrs, conditional))
        walk(root, conditional_import)

    def nearest(filename):
        return next((posixpath.join(d, filename) for d in ancestors(path)
                     if posixpath.join(d, filename) in files), None)

    for source in (nearest("Directory.Build.props"), nearest("Directory.Packages.props"),
                   path, nearest("Directory.Build.targets")):
        if source:
            visit(source)
    for tag, attrs, conditional in items:
        name = expand(attrs.get("include") or attrs.get("update") or attrs.get("remove") or "")
        if not re.fullmatch(r"[\w.-]+", name):
            issue("Unresolved package identifier")
            continue
        key = name.lower()
        target = central if tag == "packageversion" else references
        if "remove" in attrs and not conditional:
            target.pop(key, None)
            continue
        if "update" in attrs and key not in target:
            continue
        if "update" in attrs and not ("version" in attrs or "versionoverride" in attrs):
            continue
        if conditional:
            target[key] = (name, None)
            issue("Conditional NuGet package declaration")
        elif tag == "packageversion":
            target[key] = (name, expand(attrs.get("version", "")))
        else:
            value = attrs.get("versionoverride", attrs.get("version", ""))
            if "versionoverride" in attrs and props.get("centralpackageversionoverrideenabled", "").lower() == "false":
                value = None
            target[key] = (name, expand(value) if value is not None else None)
    rows = []
    for key, (name, value) in references.items():
        if value == "" and props.get("managepackageversionscentrally", "true").lower() == "true":
            value = central.get(key, (name, None))[1]
        version = declared_version(value)
        if not re.fullmatch(r"\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", version):
            report_issue(issues, path, "NuGet", f"Unresolved PackageReference version for {name}", missing=name)
            continue
        rows.append(declared_dependency(name, value, version, exact=value == f"[{version}]"))
    return rows


def resolve_nuget_project(files, issues=None):
    projects = [p for p in files if p.endswith((".csproj", ".fsproj", ".vbproj"))]
    directories = defaultdict(list)
    for p in projects:
        directories[posixpath.dirname(p)].append(p)
    out, restored, asset_dirs = {}, set(), set()
    for path, text in files.items():
        if posixpath.basename(path) != "project.assets.json":
            continue
        try:
            data = json.loads(text)
            if not isinstance(data, dict) or not ("libraries" in data or "targets" in data):
                raise ValueError
            graph = _library_graph(data)
            restore = (data.get("project") or {}).get("restore") or {}
            source = (restore.get("projectPath") or restore.get("projectUniqueName") or "").replace("\\", "/")
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
            report_issue(issues, path, "NuGet", "Invalid NuGet assets graph", invalid=True)
            continue
        out[path] = graph
        directory = posixpath.dirname(path)
        if posixpath.basename(directory) == "obj":
            directory = posixpath.dirname(directory)
        matches = [p for p in projects if source == p or source.endswith("/" + p)]
        if matches:
            # Prefer a full repo-relative suffix over a matching root filename.
            owner = max(matches, key=len)
        elif len(directories[directory]) == 1 and not source:
            owner = directories[directory][0]
        else:
            owner = None
        if owner:
            restored.add(owner)
            if len(directories[posixpath.dirname(owner)]) == 1:
                asset_dirs.add(posixpath.dirname(owner))
        elif not directories[directory]:
            asset_dirs.add(directory)
    for path, text in files.items():
        directory = posixpath.dirname(path)
        if posixpath.basename(path) != "packages.lock.json" or directory in asset_dirs:
            continue
        try:
            graph = _lock_graph(json.loads(text))
        except (TypeError, ValueError, KeyError, RecursionError):
            report_issue(issues, path, "NuGet", "Invalid NuGet lock graph", invalid=True)
            continue
        out[path] = graph
        if len(directories[directory]) == 1:
            restored.update(directories[directory])
    for path in projects:
        if path not in restored:
            try:
                out[path] = _project_declarations(path, files, issues)
            except RecursionError:
                report_issue(issues, path, "NuGet", "MSBuild nesting limit", invalid=True)
    return out


def from_project_assets(text: str) -> list[dict]:
    path = "project.assets.json"
    return resolve_nuget_project({path: text}).get(path, [])
