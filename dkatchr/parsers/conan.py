"""Conan 1 graph locks and Conan 2 recipe reference lists."""

import json
import re

from dkatchr.parsers._diagnostics import malformed
from dkatchr.parsers._locked import locked, mapping, sequence


def _recipe(ref):
    if not isinstance(ref, str):
        return None
    match = re.fullmatch(r"([\w.+-]+)/([\w.+~-]+)(?:@([\w.-]+/[\w.-]+)?)?(?:#[\w.-]+)?(?:%[\d.]+)?", ref)
    if match:
        # User/channel-qualified recipes have a separate identity from ConanCenter.
        return locked(match[1], match[2], origin="url" if match[3] else "registry")
    return None


def _node_ids(value):
    # Early Conan 1 graph locks keyed each child ID by its requirement.
    values = list(value.values()) if isinstance(value, dict) else sequence(value)
    ids = []
    for child in values:
        if isinstance(child, str) or type(child) is int:
            ids.append(str(child))
        else:
            malformed()
    return ids


def _reachable(seeds, requires):
    reached = set()
    pending = list(seeds)
    while pending:
        key = pending.pop()
        if key not in reached:
            reached.add(key)
            pending.extend(requires.get(key, ()))
    return reached


def _graph(doc):
    nodes = mapping(doc["graph_lock"]["nodes"])
    rows = {}
    recipes = []
    direct = set()
    runtime_roots = set()
    build_roots = set()
    requires = {}
    children = {}
    for key, raw in nodes.items():
        node = mapping(raw)
        requires[key] = _node_ids(node.get("requires", []))
        build = _node_ids(node.get("build_requires", []))
        children[key] = requires[key] + build
        build_roots.update(build)
        # Before 0.4 the pref also included the binary package ID and revision.
        ref = node.get("ref")
        if ref is None and isinstance(node.get("pref"), str):
            ref = node["pref"].partition(":")[0]
        is_consumer = key == "0" and ("path" in node or not ref)
        python_edges = []
        for py_ref in sequence(node.get("python_requires", [])):
            recipe = _recipe(py_ref)
            if recipe:
                recipe["scope"] = "dev"
                recipes.append(recipe)
                python_edges.append(recipe["package"])
            else:
                malformed()
        if is_consumer:
            direct.update(children[key])
            runtime_roots.update(requires[key])
            continue
        row = _recipe(ref)
        if not row:
            malformed()
            continue
        row["depends_on"] = python_edges
        if key == "0":
            runtime_roots.add(key)
        if node.get("context") == "build":
            row["scope"] = "dev"
        rows[key] = row

    build_only = _reachable(build_roots, requires) - _reachable(runtime_roots, requires)
    for key, row in rows.items():
        if all(child in rows for child in children[key]):
            row["depends_on"].extend(rows[child]["package"] for child in children[key])
        else:
            del row["depends_on"]
            malformed()
        if key in direct:
            row["direct"] = True
        if key in build_only:
            row["scope"] = "dev"
    if direct - rows.keys():
        malformed()
    return [*rows.values(), *recipes]


def from_conan_lock(text):
    doc = json.loads(text)
    if doc.get("version") in ("0.4", "0.3", "0.2", "0.1") and "graph_lock" in doc:
        return _graph(doc)
    if doc.get("version") != "0.5":
        return malformed()
    rows = []
    for field in ("requires", "build_requires", "python_requires", "config_requires"):
        for ref in sequence(doc.get(field, [])):
            if isinstance(ref, list) and len(ref) == 2:
                ref = ref[0]  # Conan 2 can store binary package IDs beside the recipe
            row = _recipe(ref)
            if row:
                if field != "requires":
                    row["scope"] = "dev"
                rows.append(row)
            else:
                malformed()
    return rows
