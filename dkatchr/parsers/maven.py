"""Resolve Maven project dependencies against parent models and imported BOMs."""

import posixpath
import re
import xml.etree.ElementTree as ET

from dkatchr.config import BUILD_MODEL_MAX_DEPTH, MAVEN_POM_MAX_FETCHES
from dkatchr.parsers._common import (
    declared_dependency, declared_version, merge_conditions, strip_xml_namespace, substitute_properties,
)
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


def _profile_condition(profile) -> str:
    activation = _child(profile, "activation")
    kinds = []
    if activation is not None:
        if (_child_text(activation, "activeByDefault") or "").lower() == "true":
            return ""
        kinds = sorted({strip_xml_namespace(child.tag) for child in activation} - {"activeByDefault"})
    label = f"profile:{_child_text(profile, 'id') or 'unknown'}"
    return f"{label} ({', '.join(kinds)})" if kinds else label


def _section(root) -> dict:
    """Read declarations in one scope, including nested plugin dependencies."""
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
    return {"props": props, "managed": managed, "deps": deps}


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
    # Detach profiles before walking nested declarations in the base project.
    profiles = []
    for child in list(root):
        if strip_xml_namespace(child.tag) == "profiles":
            root.remove(child)
            profiles.extend(p for p in child if strip_xml_namespace(p.tag) == "profile")
    base = _section(root)
    sections = [("", base)]
    for profile in profiles:
        condition = _profile_condition(profile)
        section = _section(profile)
        if not condition:
            base["props"].update(section["props"])
        sections.append((condition, section))
    return {"g": _child_text(root, "groupId") or (par or {}).get("g"),
            "a": _child_text(root, "artifactId"),
            "v": _child_text(root, "version") or (par or {}).get("v"),
            "parent": par, "props": base["props"], "sections": sections}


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
        props, managed, imports, deps, own_pins = {}, {}, {}, {}, {}
        for model in reversed(chain):
            props = _base_props(model, props)
        for model in reversed(chain):
            # A parent's project.version denotes that parent's own version.
            context = _base_props(model, props)
            context.update({k: props[k] for k in model["props"]})
            for condition, section in model["sections"]:
                # Profile-local overrides must never supply a default version.
                values = context | section["props"] if condition else context
                for entry in section["managed"]:
                    g, a, v = (_substitute(entry[k], values) for k in ("g", "a", "v"))
                    if entry["scope"] == "import" and entry["type"] == "pom":
                        imports[g, a, condition] = {"g": g, "a": a, "v": v}
                    else:
                        managed.setdefault((g, a), {})[condition] = v
                        if model is chain[0] and entry["scope"] != "import":
                            own_pins[g, a, condition] = entry["scope"]
                for dep in section["deps"]:
                    item = {k: _substitute(v, values) for k, v in dep.items()}
                    deps[item["g"], item["a"], condition] = item

        for (_, _, condition), ref in imports.items():
            bom = locate(ref, {})
            if bom is None:
                problems.add("Imported BOM unavailable")
                continue
            if bom in seen or len(seen) >= BUILD_MODEL_MAX_DEPTH:
                problems.add("Parent or BOM cycle or depth limit")
                continue
            bom_managed, _, _, errors = resolve(bom, seen)
            problems.update(errors)
            for name, pins in bom_managed.items():
                for source, version in pins.items():
                    required = " & ".join(dict.fromkeys(filter(None, (condition, source))))
                    managed.setdefault(name, {}).setdefault(required, version)
        result = managed, deps, own_pins, problems
        if "Parent or BOM cycle or depth limit" not in problems:
            cache[key] = result
        return result

    out = {}
    for path in poms:
        if path not in models:
            continue
        managed, declarations, own_pins, problems = resolve(path, frozenset())
        for problem in sorted(problems):
            report_issue(on_issues, path, "Maven", problem)
        rows = {}
        claimed = set()

        def emit(g, a, requirement, scope, condition, *, inferred=False):
            version = declared_version(requirement)
            if not version or version in ("LATEST", "RELEASE"):
                if not inferred:
                    report_issue(on_issues, path, "Maven", f"Unresolved dependency version for {g}:{a}",
                                 missing=f"{g}:{a}")
                return
            row = declared_dependency(f"{g}:{a}", requirement, version,
                                      exact=requirement in (version, f"[{version}]"))
            if inferred:
                row.update(version_kind="inferred", version_source="managed", indirect=True)
            else:
                claimed.add((g, a, condition))
            if scope == "test":
                row["scope"] = "dev"
            if condition:
                row["conditional"] = condition
            existing = rows.get((g, a, version))
            # An inferred pin cannot replace a declaration or make a
            # profile-only declaration look like a default dependency.
            if inferred and existing and existing["version_source"] == "declared":
                return
            if existing is None or (not condition and existing.get("conditional")):
                rows[g, a, version] = row
            else:
                if condition and existing.get("conditional") and scope != "test":
                    existing.pop("scope", None)
                merge_conditions(existing, row)

        for (g, a, condition), dep in declarations.items():
            if not all(re.fullmatch(r"[\w.-]+", part) for part in (g, a)):
                report_issue(on_issues, path, "Maven", "Unresolved Maven dependency coordinate")
                continue
            pins = managed.get((g, a), {})
            requirement = dep["v"] or pins.get(condition, pins.get("", ""))
            emit(g, a, requirement, dep["scope"], condition)
            # A versionless base declaration can resolve differently under a
            # profile. Keep those versions separate from its default pin.
            if not condition and not dep["v"]:
                for source, version in pins.items():
                    if source and (g, a, source) not in declarations:
                        emit(g, a, version, dep["scope"], source)

        # Only this POM's unclaimed pins are inferred. Imported BOMs can
        # manage whole platforms and never contribute standalone rows.
        for (g, a, condition), scope in own_pins.items():
            if (g, a, condition) in claimed or not all(re.fullmatch(r"[\w.-]+", part) for part in (g, a)):
                continue
            emit(g, a, managed[g, a][condition], scope, condition, inferred=True)
        out[path] = list(rows.values())
    return out


def from_pom_xml(text: str) -> list[dict]:
    return resolve_maven_project({"pom.xml": text}).get("pom.xml", [])
