"""Resolve Maven project dependencies against parent models and imported BOMs."""

import posixpath
import re
import xml.etree.ElementTree as ET

from dkatchr.config import BUILD_MODEL_MAX_DEPTH, MAVEN_POM_MAX_FETCHES
from dkatchr.parsers._common import declared_dependency, declared_version, strip_xml_namespace, substitute_properties
from dkatchr.parsers._diagnostics import report_issue
from dkatchr.parsers.gradle import from_gradle_lockfile as from_gradle_lockfile  # compatibility


_PROP_RE = re.compile(r"\$\{([^}]+)\}")


def _child_text(elem, name: str) -> str | None:
    for child in elem:
        if strip_xml_namespace(child.tag) == name and child.text:
            return child.text.strip()
    return None


def _child(elem, name: str):
    for child in elem:
        if strip_xml_namespace(child.tag) == name:
            return child
    return None


def _read_pom(text: str) -> dict | None:
    """The parts of a pom the effective-model resolution needs. None on bad XML."""
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError, LookupError):
        return None
    if strip_xml_namespace(root.tag) != "project":
        return None
    parent = _child(root, "parent")
    par = None
    if parent is not None:
        par = {"g": _child_text(parent, "groupId"), "a": _child_text(parent, "artifactId"),
               "v": _child_text(parent, "version"),
               "rel": ("../pom.xml" if _child(parent, "relativePath") is None else
                       _child_text(parent, "relativePath") or "")}
    props: dict[str, str] = {}
    pe = _child(root, "properties")
    if pe is not None:
        for prop in pe:
            props[strip_xml_namespace(prop.tag)] = (prop.text or "").strip()
    managed = []
    dm = _child(root, "dependencyManagement")
    deps_el = _child(dm, "dependencies") if dm is not None else None
    for d in (list(deps_el) if deps_el is not None else []):
        if strip_xml_namespace(d.tag) != "dependency":
            continue
        managed.append({"g": _child_text(d, "groupId"), "a": _child_text(d, "artifactId"),
                        "v": _child_text(d, "version"), "scope": _child_text(d, "scope"),
                        "type": _child_text(d, "type")})
    # Nested declarations (including plugin dependencies) were supported by the
    # single-file parser. Management entries supply versions to consumers.
    management_entries = {
        dep for section in root.iter() if strip_xml_namespace(section.tag) == "dependencyManagement"
        for dep in section.iter() if strip_xml_namespace(dep.tag) == "dependency"
    }
    deps = []
    for d in root.iter():
        if strip_xml_namespace(d.tag) != "dependency" or d in management_entries:
            continue
        deps.append({"g": _child_text(d, "groupId"), "a": _child_text(d, "artifactId"),
                     "v": _child_text(d, "version"), "scope": _child_text(d, "scope")})
    return {"g": _child_text(root, "groupId") or (par or {}).get("g"),
            "a": _child_text(root, "artifactId"),
            "v": _child_text(root, "version") or (par or {}).get("v"),
            "parent": par, "props": props, "managed": managed, "deps": deps}


def _substitute(value: str | None, props: dict[str, str]) -> str:
    """Resolve ${...} references, following chains (a property defined in terms
    of another) up to a fixed depth. Unknown references are left in place."""
    if not value:
        return ""
    for _ in range(10):
        new = substitute_properties(_PROP_RE, value, lambda m: props.get(m[1], m[0]))
        if new == value:
            break
        value = new
    return value


def _base_props(model: dict, inherited: dict[str, str]) -> dict[str, str]:
    props = dict(inherited)
    par = model.get("parent") or {}
    if par.get("v"):
        props["project.parent.version"] = props["parent.version"] = par["v"]
    if par.get("g"):
        props["project.parent.groupId"] = par["g"]
    for key, val in (("groupId", model["g"]), ("artifactId", model["a"]), ("version", model["v"])):
        if val:
            props[f"project.{key}"] = props[f"pom.{key}"] = val
            if key == "version":
                props["version"] = val
    props.update(model["props"])
    return props


def resolve_maven_project(poms: dict[str, str], on_issues=None, *, get_pom=None) -> dict[str, list[dict]]:
    """Build effective models from local GAVs and an injected Central lookup."""
    models = {}
    local = {}
    for path, text in poms.items():
        model = _read_pom(text)
        if model is None:
            report_issue(on_issues, path, "Maven", "Invalid POM", invalid=True)
            continue
        models[path] = model
        props = _base_props(model, {})
        gav = tuple(_substitute(model[k], props) for k in ("g", "a", "v"))
        local[gav] = path

    external = {}

    def locate(ref, props, relative=None):
        gav = tuple(_substitute(ref[k], props) for k in ("g", "a", "v"))
        if not all(gav) or any("$" in field for field in gav):
            return None
        if relative in models:
            m = models[relative]
            if tuple(_substitute(m[k], _base_props(m, {})) for k in ("g", "a", "v")) == gav:
                return relative
        if gav in local:
            return local[gav]
        if gav not in external and get_pom and len(external) < MAVEN_POM_MAX_FETCHES:
            try:
                content = get_pom(*gav)
                model = _read_pom(content) if content else None
            except Exception:
                model = None
            external[gav] = model
        if external.get(gav) is not None:
            models[gav] = external[gav]
            return gav
        return None

    cache = {}

    def resolve(key, stack):
        if key in cache:
            return cache[key]
        chain = []
        seen = set(stack)
        problems = set()
        cursor = key
        while cursor is not None:
            if cursor in seen or len(seen) >= BUILD_MODEL_MAX_DEPTH:
                problems.add("Parent or BOM cycle or depth limit")
                break
            seen.add(cursor)
            model = models[cursor]
            chain.append(model)
            parent = model["parent"]
            if not parent:
                break
            relative = None
            if isinstance(cursor, str) and parent["rel"]:
                relative = posixpath.normpath(posixpath.join(posixpath.dirname(cursor), parent["rel"]))
                if not relative.endswith(".xml"):
                    relative = posixpath.join(relative, "pom.xml")
            cursor = locate(parent, _base_props(model, {}), relative)
            if cursor is None:
                problems.add("Parent POM unavailable")

        # Maven assembles inheritance before interpolating property references.
        # In particular a child can override the version of its parent's BOM.
        props, managed, imports, deps = {}, {}, {}, {}
        for model in reversed(chain):
            props = _base_props(model, props)
        for model in reversed(chain):
            # A parent's project.version denotes that parent's own version.
            context = _base_props(model, props)
            context.update({k: props[k] for k in model["props"]})
            for entry in model["managed"]:
                g, a, v = (_substitute(entry[k], context) for k in ("g", "a", "v"))
                if entry["scope"] == "import" and entry["type"] == "pom":
                    imports[g, a] = {"g": g, "a": a, "v": v}
                else:
                    managed[g, a] = v
            for dep in model["deps"]:
                item = {k: _substitute(v, context) for k, v in dep.items()}
                deps[item["g"], item["a"]] = item

        for ref in imports.values():
            bom = locate(ref, {})
            if bom is None:
                problems.add("Imported BOM unavailable")
                continue
            if bom in seen or len(seen) >= BUILD_MODEL_MAX_DEPTH:
                problems.add("Parent or BOM cycle or depth limit")
                continue
            bom_managed, _, errors = resolve(bom, seen)
            problems.update(errors)
            for name, version in bom_managed.items():
                managed.setdefault(name, version)
        result = managed, deps.values(), problems
        if "Parent or BOM cycle or depth limit" not in problems:
            cache[key] = result
        return result

    out = {}
    for path in poms:
        if path not in models:
            continue
        managed, declarations, problems = resolve(path, frozenset())
        for problem in sorted(problems):
            report_issue(on_issues, path, "Maven", problem)
        rows = {}
        for dep in declarations:
            g, a = dep["g"], dep["a"]
            requirement = dep["v"] or managed.get((g, a), "")
            version = declared_version(requirement)
            if not all(re.fullmatch(r"[\w.-]+", part) for part in (g, a)):
                report_issue(on_issues, path, "Maven", "Unresolved Maven dependency coordinate")
                continue
            if not version or version in ("LATEST", "RELEASE"):
                report_issue(on_issues, path, "Maven", f"Unresolved dependency version for {g}:{a}", missing=f"{g}:{a}")
                continue
            row = declared_dependency(f"{g}:{a}", requirement, version,
                                      exact=requirement in (version, f"[{version}]"))
            if dep["scope"] == "test":
                row["scope"] = "dev"
            rows[g, a] = row
        # A pom's own <dependencyManagement> pins transitives the build may pull in (imported BOMs are
        # excluded: they manage whole platforms). Report each unclaimed pin as an inferred version.
        for entry in models[path]["managed"]:
            g, a = entry["g"], entry["a"]
            if entry.get("scope") == "import" or (g, a) in rows or not all(re.fullmatch(r"[\w.-]+", part or "") for part in (g, a)):
                continue
            version = declared_version(managed.get((g, a), ""))
            if not version or version in ("LATEST", "RELEASE"):
                continue
            row = declared_dependency(f"{g}:{a}", managed[(g, a)], version, exact=False)
            row.update(version_kind="inferred", version_source="managed", indirect=True)
            if entry.get("scope") == "test":
                row["scope"] = "dev"
            rows[g, a] = row
        out[path] = list(rows.values())
    return out


def from_pom_xml(text: str) -> list[dict]:
    return resolve_maven_project({"pom.xml": text}).get("pom.xml", [])
