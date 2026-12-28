"""
Inventory extraction — turn a manifest file's text into inventory rows.

MOVED FROM: dkatchr/output.py (extract_file_inventory).
WHY: This function dispatches parsers, which is core logic, not output
formatting. The old name 'output.py' hid that.
"""

import os

from dkatchr.config import LOCKFILE_SOURCES
from dkatchr.manifest_text import manifest_text
from dkatchr.parsers import manifest_handler, project_ecosystem
from dkatchr.parsers._common import mark_dev_closure, merge_conditions
from dkatchr.parsers._diagnostics import malformed, report_issue


def extract_file_inventory(file_path: str, content: str) -> list[dict]:
    """
    Run the appropriate parser for this filename and return inventory rows
    tagged with file path + ecosystem. Rule-agnostic.
    """
    filename = os.path.basename(file_path)
    handler = manifest_handler(filename)
    if handler is None:
        return []
    content = manifest_text(content)
    if not content:
        return []
    ecosystem, parser = handler
    try:
        return [_to_row(file_path, ecosystem, dep) for dep in parser(content)]
    except Exception:
        # Historical callers expect a list. A scanning caller additionally
        # collects the parse failure for the specific file being processed.
        return malformed()


def _project_files(files: dict[str, str | None]) -> dict[str, str]:
    """Omit blank files but retain failed reads as unavailable project inputs."""
    result = {}
    for path, content in files.items():
        if content is None:
            # Resolvers need to know a referenced file exists but could not be read.
            result[path] = ""
        elif text := manifest_text(content):
            result[path] = text
    return result


def extract_maven_project_inventory(poms: dict[str, str], on_issues=None, *, get_pom=None) -> list[dict]:
    """Inventory rows for all of a repo's pom.xml files at once, so each pom
    inherits properties and managed versions from its available parents and
    BOMs (see dkatchr.parsers.maven.resolve_maven_project). The per-file
    extract_file_inventory() path stays for callers that see one pom at a time
    (the historical walk)."""
    from dkatchr.parsers.maven import resolve_maven_project
    rows: list[dict] = []
    for path, deps in resolve_maven_project(_project_files(poms), on_issues, get_pom=get_pom).items():
        rows.extend(_to_row(path, "Maven", dep) for dep in deps)
    return rows


def extract_project_inventory(projects, get_pom, issues, on_progress=None):
    """Resolve each build format against the files of the current repository."""
    from dkatchr.parsers.go import resolve_go_project
    from dkatchr.parsers.gradle import resolve_gradle_project
    from dkatchr.parsers.maven import resolve_maven_project
    from dkatchr.parsers.nuget import resolve_nuget_project
    from dkatchr.parsers.vcpkg import resolve_project as resolve_vcpkg_project
    resolvers = {"vcpkg": resolve_vcpkg_project, "Maven": resolve_maven_project, "Gradle": resolve_gradle_project,
                 "NuGet": resolve_nuget_project, "Go": resolve_go_project}
    rows = []
    for fmt, inputs in projects.items():
        files = _project_files(inputs)
        if not files:
            continue
        if on_progress:
            on_progress({"phase": "resolving_projects", "format": fmt, "total": len(files)})
        ecosystem = project_ecosystem(fmt)
        resolver = resolvers[fmt]
        try:
            kwargs = {"get_pom": get_pom} if fmt == "Maven" else {}
            resolved = resolver(files, issues, **kwargs)
        except Exception:
            for path, content in files.items():
                report_issue(issues, path, ecosystem, "Project resolution failed", invalid=True)
                if fmt == "Maven":
                    rows.extend(extract_file_inventory(path, content))
            continue
        for path, deps in resolved.items():
            rows.extend(_to_row(path, ecosystem, dep) for dep in deps)
    return rows


def _to_row(file_path: str, ecosystem: str, dep: dict) -> dict:
    row = {
        "file":           file_path,
        "ecosystem":      ecosystem,
        "package":        dep["package"],
        "version":        dep["version"],
        "version_source": dep["version_source"],
        "version_kind":   dep["version_kind"],
        # Where the dependency resolves from. Parsers set a non-registry
        # origin (path|git|workspace|url) only when they detect one;
        # "registry" is materialized here so every row carries the field
        # (the dependency-confusion pass and the CSV/DB layers read it).
        "origin":         dep.get("origin", "registry"),
    }
    # The URL the lockfile records the dep as resolving from — carried
    # only when the format records one (absent = no signal, deliberately
    # NOT materialized: absence must never read as public or private).
    # Consumed by the Dependency Confusion Exposure audit check.
    for key in ("requirement", "conditional", "configurations", "indirect", "origin_path", "replaces",
                "checksum_confirmed", "retracted", "registry_baseline", "port_version"):
        if key in dep:
            row[key] = dep[key]
    if dep.get("resolved_url"):
        row["resolved_url"] = dep["resolved_url"]
    # Dependency edges (names this package depends on), for the
    # dependency-graph reachability pass. Carried ONLY when the format
    # records them: key present (even []) = edges known, key absent =
    # unknown. Never materialize a default — [] would claim "no deps".
    if "depends_on" in dep:
        row["depends_on"] = list(dep["depends_on"])
    # "dev" when the manifest marks the dependency development/test-only
    # (devDependencies, packages-dev, Pipfile develop, poetry dev groups,
    # Gemfile development/test groups, Maven test scope, test-only Gradle
    # configurations, npm lockfile dev flags). Absent = runtime or unknown.
    if dep.get("scope") == "dev":
        row["scope"] = "dev"
    if dep.get("pinned"):
        row["pinned"] = True
    if dep.get("direct"):
        row["direct"] = True
    return row


# Lockfiles that record dependency edges but NOT which packages are
# development-only — dev scope has to be derived from the manifest's roots.
_NO_DEV_INFO_LOCKFILES = frozenset({"yarn.lock", "pnpm-lock.yaml", "Gemfile.lock"})


def propagate_dev_scope(inventory: list[dict]) -> None:
    """Mark lockfile packages development-only when they are reachable ONLY
    from dev dependencies, for lockfiles that do not record dev flags
    themselves (yarn.lock, pnpm-lock.yaml, Gemfile.lock). In place.

    Per directory: roots are the manifest's declared rows plus the lockfile's
    own `direct` rows (Gemfile.lock DEPENDENCIES — complete even for gems the
    Gemfile lists without a version); a root is dev when every declared row for
    it says so. A lockfile package reached from any non-dev root stays runtime:
    marking a production package dev-only would halve its score, so the rule
    errs toward runtime."""
    by_dir: dict[tuple[str, str], list[dict]] = {}
    for row in inventory:
        by_dir.setdefault((row.get("ecosystem", ""), os.path.dirname(row.get("file", ""))), []).append(row)
    locked_dirs = {k for k, rows in by_dir.items()
                   if any(r.get("version_source") in LOCKFILE_SOURCES for r in rows)}
    for (eco, d), rows in by_dir.items():
        lock_rows = [r for r in rows
                     if os.path.basename(r.get("file", "")) in _NO_DEV_INFO_LOCKFILES]
        if not lock_rows:
            continue
        # Workspaces: one lockfile serving manifests in sub-folders (that have
        # no lockfile of their own). Their roots aren't visible from here, so
        # nothing in this lockfile can be proven dev-only — skip.
        prefix = f"{d}/" if d else ""
        if any(e == eco and sd != d and sd.startswith(prefix) and (e, sd) not in locked_dirs
               and any(r.get("version_source") == "declared" for r in srows)
               for (e, sd), srows in by_dir.items()):
            continue
        declared: dict[str, bool] = {}          # name -> all declared rows dev?
        for r in rows:
            if r.get("version_source") == "declared":
                declared[r["package"]] = declared.get(r["package"], True) and r.get("scope") == "dev"
        if not any(declared.values()):
            continue                            # no dev roots: nothing to mark
        roots = set(declared) | {r["package"] for r in lock_rows if r.get("direct")}
        mark_dev_closure(lock_rows, {n for n in roots if not declared.get(n, False)},
                         {n for n in roots if declared.get(n, False)})


def prefer_cargo_lock(inventory: list[dict]) -> list[dict]:
    """Only use Cargo declarations as inventory when their crate is unlocked."""
    locked = {(os.path.dirname(r["file"]), r["package"]) for r in inventory
              if os.path.basename(r["file"]) == "Cargo.lock"}
    return [r for r in inventory if os.path.basename(r["file"]) != "Cargo.toml"
            or (os.path.dirname(r["file"]), r["package"]) not in locked]


def _attribution_priority(row: dict) -> int:
    """Prefer a manifest declaration, then a restored graph, then a resolver inference."""
    source = row.get("version_source")
    if row.get("ecosystem") == "Go" and source == "resolved":
        # The go.mod itself records the selected version.
        return -1
    if source == "transitive":
        return 2
    return 1 if source in LOCKFILE_SOURCES else 0


def dedupe_inventory(inventory: list[dict]) -> list[dict]:
    """
    Collapse duplicate dependencies to one row each.

    Keep the declaring manifest for attribution and merge evidence from lock
    rows for the same version. Go workspace and path replacements describe a
    different source tree from the registry package of the same name/version.

    MOVED FROM: dkatchr/scanner.py (was _dedupe_inventory).
    WHY: It's a pure inventory operation, reusable outside scan_repo.
    """
    groups: dict[tuple, list[dict]] = {}
    for dep in inventory:
        key = (dep.get("ecosystem", ""), dep.get("package", ""), dep.get("version", ""))
        if dep.get("ecosystem") == "Go":
            key += (dep.get("origin", "registry"), dep.get("origin_path"), dep.get("replaces"))
        if dep.get("ecosystem") in ("Pub", "Hex", "SwiftURL", "CRAN", "Hackage", "ConanCenter",
                                    "CocoaPods", "vcpkg"):
            key += (dep.get("origin", "registry"),)
        if dep.get("ecosystem") == "vcpkg":
            # The same minimum in another project is still a declaration.
            key += (dep.get("version_kind"), dep.get("registry_baseline"), dep.get("port_version", 0))
        groups.setdefault(key, []).append(dep)

    rows = []
    for group in groups.values():
        if len(group) == 1:
            rows.append(group[0])
            continue
        # A parent POM can pin the version a child uses only in a profile.
        # Management alone is not evidence that a default build installs it.
        if group[0].get("ecosystem") == "Maven":
            group = [r for r in group if r.get("version_source") != "managed"] or group
        primary = min(group, key=lambda row: (bool(row.get("conditional")), _attribution_priority(row)))
        kept = primary.copy()
        if kept.get("ecosystem") == "NuGet":
            paths = {path for dep in group for path in dep.get("source_files", [dep["file"]])}
            if len(paths) > 1:
                kept["source_files"] = sorted(paths)
        for other in group:
            if other is not primary:
                _merge_evidence(kept, other)
        rows.append(kept)
    return rows


def _merge_evidence(kept: dict, other: dict) -> None:
    merge_conditions(kept, other)
    # A lockfile pinned this exact version, so it IS resolved, even when
    # the declared row (kept above for blame) is the one that survives.
    # Leaving it "declared" made osv_enrich skip the version whenever the
    # package had other resolved versions in the repo (^4.1.0 + a lockfile
    # 4.1.0 alongside 3.14.1 elsewhere -> 4.1.0 was never queried).
    sources = {kept.get("version_source"), other.get("version_source")}
    if sources & LOCKFILE_SOURCES:
        kept["version_source"] = "lockfile" if "lockfile" in sources else "resolved"
        kept["version_kind"] = "exact"
    elif other.get("version_kind") == "exact":
        kept["version_kind"] = "exact"
    for field in ("resolved_url", "requirement"):
        if field in other:
            kept.setdefault(field, other[field])
    if "configurations" in other:
        kept["configurations"] = sorted(set(kept.get("configurations", ())) | set(other["configurations"]))
    for field in ("checksum_confirmed", "retracted", "direct"):
        if other.get(field):
            kept[field] = True
    if kept.get("direct") and "indirect" in kept:
        kept["indirect"] = False
    # Dev-only survives a merge only when BOTH rows say so: one runtime
    # occurrence makes the package part of the shipped product.
    if not (kept.get("scope") == "dev" and other.get("scope") == "dev"):
        kept.pop("scope", None)
    # OR-merge internality: if EITHER merged row carried a non-registry
    # origin, the surviving row keeps it. A dep that is path/git/workspace
    # in one manifest is internal, period — the registry-shaped duplicate
    # must not wash that signal out of the confusion pass.
    if (kept.get("origin", "registry") == "registry"
            and other.get("origin", "registry") != "registry"):
        kept["origin"] = other["origin"]
    # Edges: a lockfile row knows them, a manifest row doesn't. The same
    # (eco, package, version) has the same dependencies wherever it is
    # recorded, so known-from-either wins and both edge lists union.
    if "depends_on" in other:
        kept["depends_on"] = sorted(set(kept.get("depends_on", [])) | set(other["depends_on"]))
