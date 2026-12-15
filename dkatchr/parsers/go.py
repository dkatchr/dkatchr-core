"""Go module requirements, with workspace and replacement context."""

from collections import defaultdict
import posixpath
import re
import shlex

from dkatchr.parsers._diagnostics import report_issue


def _directives(text, path, issues):
    result = defaultdict(list)
    block = None
    for line in text.splitlines():
        line, _, comment = line.partition("//")
        try:
            words = shlex.split(line.replace("`", '"'))
        except ValueError:
            report_issue(issues, path, "Go", "Invalid module directive", invalid=True)
            continue
        if not words:
            continue
        if words == [")"]:
            block = None
            continue
        key = block or words.pop(0)
        if words == ["("]:
            block = key
        elif words:
            result[key].append((words, comment.strip()))
    if block or (posixpath.basename(path) == "go.mod" and not (result["module"] or result["require"])):
        report_issue(issues, path, "Go", "Invalid module manifest", invalid=True)
    return result


def _version_key(value):
    m = re.fullmatch(r"v(\d{1,18})\.(\d{1,18})\.(\d{1,18})(?:-([\w.-]+))?(?:\+[\w.-]+)?", value)
    if not m:
        return None
    # Numeric pre-release identifiers precede text and compare numerically.
    prerelease = tuple((0, len(s), s) if s.isdigit() else (1, s)
                       for s in (m[4] or "").split("."))
    return int(m[1]), int(m[2]), int(m[3]), not m[4], prerelease


def _has_pruned_graph(model):
    """Use the module's language version, independent of the workspace or toolchain."""
    directives = model["go"]
    if len(directives) != 1:
        return False
    words, _ = directives[0]
    if len(words) != 1:
        return False
    release = re.fullmatch(r"([1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)|(?:rc|beta)[0-9]+)?", words[0])
    if not release:
        return False
    major, minor = release.groups()
    return major != "1" or len(minor) > 2 or int(minor) >= 17


def _replacements(model, path, issues):
    result = {}
    for words, _ in model["replace"]:
        if "=>" not in words:
            report_issue(issues, path, "Go", "Invalid module replacement", invalid=True)
            if words:
                result[(words[0],)] = None
            continue
        sep = words.index("=>")
        left, right = words[:sep], words[sep + 1:]
        if len(left) not in (1, 2):
            report_issue(issues, path, "Go", "Invalid module replacement", invalid=True)
            continue
        target = None
        if len(right) == 2 and _version_key(right[1]):
            target = (right[0], right[1], "registry")
        elif len(right) == 1 and (right[0].startswith(("./", "../", "/")) or right[0] in (".", "..")):
            target = (posixpath.normpath(posixpath.join(posixpath.dirname(path), right[0])), "", "path")
        if target is None:
            report_issue(issues, path, "Go", "Unresolved module replacement")
        result[tuple(left)] = target
    return result


def _checksums(text, path, issues):
    checks = set()
    for line in text.splitlines():
        words = line.split()
        if not words:
            continue
        if len(words) != 3 or not words[1].startswith("v") or not words[2].startswith("h1:"):
            report_issue(issues, path, "Go", "Invalid module checksum", invalid=True)
        elif not words[1].endswith("/go.mod"):
            checks.add((words[0], words[1]))
    return checks


def resolve_go_project(files, issues=None):
    models = {p: _directives(t, p, issues) for p, t in files.items() if posixpath.basename(p) == "go.mod"}
    sums = {p: _checksums(t, p, issues) for p, t in files.items() if posixpath.basename(p) == "go.sum"}
    groups = defaultdict(list)
    # A go.work applies only to its explicitly listed modules.
    work_models = {}
    membership = defaultdict(list)
    for path, text in files.items():
        if posixpath.basename(path) != "go.work":
            continue
        work_models[path] = work = _directives(text, path, issues)
        for words, _ in work["use"]:
            if len(words) != 1:
                report_issue(issues, path, "Go", "Invalid workspace member", invalid=True)
                continue
            member = posixpath.normpath(posixpath.join(posixpath.dirname(path), words[0], "go.mod"))
            if member in models:
                membership[member].append(path)
            else:
                report_issue(issues, path, "Go", "Workspace member unavailable")
    retracted = defaultdict(list)
    for path, model in models.items():
        work = membership[path]
        if len(set(work)) > 1:
            report_issue(issues, path, "Go", "Ambiguous workspace membership")
            continue
        groups[work[0] if work else path].append(path)
        for words, _ in model["module"]:
            for spec, _ in model["retract"]:
                bounds = " ".join(spec).strip("[]").split(",")
                low, high = _version_key(bounds[0].strip()), _version_key(bounds[-1].strip())
                if low and high:
                    retracted[words[0]].append((low, high))

    out = {}
    for group, paths in groups.items():
        members, excluded, replacements, selected = {}, set(), {}, {}
        checks = set()
        work = work_models.get(group)
        overrides = _replacements(work, group, issues) if work is not None else {}
        for path in paths:
            model = models[path]
            for words, _ in model["module"]:
                members[(words[0],)] = (posixpath.dirname(path) or ".", "", "workspace")
            excluded.update(tuple(w) for w, _ in model["exclude"])
            for key, target in _replacements(model, path, issues).items():
                replacements[key] = target if replacements.get(key, target) == target else None
            checks.update(sums.get(posixpath.join(posixpath.dirname(path), "go.sum"), ()))
        for path in paths:
            for words, _ in models[path]["require"]:
                if len(words) != 2 or not _version_key(words[1]):
                    report_issue(issues, path, "Go", "Invalid module requirement")
                    continue
                if tuple(words) in excluded:
                    report_issue(issues, path, "Go", "Required module version is excluded")
                    continue
                name, version = words
                if name not in selected or _version_key(version) > _version_key(selected[name]):
                    selected[name] = version
        for path in paths:
            rows = out[path] = []
            pruned = _has_pruned_graph(models[path])
            for words, comment in models[path]["require"]:
                if len(words) != 2 or not _version_key(words[1]) or tuple(words) in excluded:
                    continue
                name, version = words[0], selected[words[0]]
                target = (name, version, "registry")
                replaced = False
                for rules in (overrides, members, replacements):
                    key = (name, version) if (name, version) in rules else (name,)
                    if key in rules:
                        target = rules[key]
                        replaced = rules is not members
                        break
                if not target:
                    report_issue(issues, path, "Go", "Unresolved module replacement")
                    continue
                source, actual, origin = target
                indirect = comment.split()[:1] == ["indirect"]
                row = {"package": source if origin == "registry" else name, "version": actual or version,
                       "version_source": "declared", "version_kind": "declared_minimum",
                       "requirement": words[1], "origin": origin, "indirect": indirect, "direct": not indirect}
                if origin != "registry":
                    row.update(origin_path=source, version=source, version_kind="inferred")
                else:
                    if pruned or replaced:
                        row.update(version_source="resolved", version_kind="exact")
                    if (source, actual) in checks:
                        row["checksum_confirmed"] = True
                    if target != (name, version, "registry"):
                        row["origin_path"] = source
                if name != source and origin == "registry":
                    row["replaces"] = name
                if origin == "registry" and any(lo <= _version_key(actual) <= hi
                                                for lo, hi in retracted[source]):
                    row["retracted"] = True
                rows.append(row)
            if not pruned:
                rows.extend(_unpruned_checksum_rows(rows, sums.get(posixpath.join(posixpath.dirname(path), "go.sum"), ()),
                                                    excluded, members))
    return out


def _unpruned_checksum_rows(rows, checks, excluded, members):
    """Before Go 1.17 a go.mod omits most indirect modules; its go.sum covers the full module graph.

    Each module named only by go.sum is reported once, at its highest checksummed version (what minimal
    version selection picks from the full graph). The version is inferred, never claimed as resolved.
    """
    required = {name for row in rows for name in (row["package"], row.get("replaces")) if name}
    highest = {}
    for name, version in checks:
        if name in required or (name,) in members or (name, version) in excluded or not _version_key(version):
            continue
        if name not in highest or _version_key(version) > _version_key(highest[name]):
            highest[name] = version
    return [{"package": name, "version": version, "version_source": "go.sum", "version_kind": "inferred",
             "origin": "registry", "indirect": True, "direct": False, "checksum_confirmed": True}
            for name, version in sorted(highest.items())]


def from_go_mod(text: str) -> list[dict]:
    return resolve_go_project({"go.mod": text})["go.mod"]


def from_go_sum(text: str) -> list[dict]:
    """Checksums corroborate a requirement, never establish one independently."""
    _checksums(text, "go.sum", None)
    return []
