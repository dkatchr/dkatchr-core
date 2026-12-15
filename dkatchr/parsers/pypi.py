"""PyPI: requirements*.txt, Pipfile.lock, poetry.lock, setup.py, setup.cfg, pyproject.toml.

Dependency `resolved_url` (Dependency Confusion Exposure signal): the two
lockfiles record which index served each package, and the parsers carry it —
  - poetry.lock: the [package.source] sub-table (type + url). An ABSENT source
    table means "default PyPI" per poetry semantics, so the parser materializes
    the implicit default as PYPI_DEFAULT_INDEX_URL (otherwise the PUBLIC side
    of a resolution flip would be invisible). type git/directory/file/url
    sources additionally get a non-registry `origin` — consistent with how
    Gemfile.lock GIT/PATH sections and Cargo.lock git sources already parse.
  - Pipfile.lock: each package's `index` name joined to its URL in the
    _meta.sources block. An absent index ref is attributed only when exactly
    one source is declared (ambiguous otherwise — best-effort by design).
    git/path entries (no version key) now parse as origin rows, mirroring the
    npm/ruby treatment (their raw spec stands in as the version).
requirements.txt records no index URL — origin-only coverage there.
"""

import json
import re

from dkatchr.parsers._diagnostics import malformed, unresolved
from dkatchr.parsers._common import clean_declared_version, declared_dependency, toml_packages, tomllib
from dkatchr.config import PYPI_DEFAULT_INDEX_URL

# `#egg=name` fragment on a VCS/archive URL — pip's way of naming a direct ref.
_EGG_RE = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)", re.IGNORECASE)
# PEP 508 direct reference: "name [extras] @ <url>"
_PEP508_DIRECT_RE = re.compile(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*@\s*(\S+)$")
# Classic pinned/ranged requirement: "name[extras] ==1.2.3"
_REQ_RE = re.compile(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*([<>=!~]+)\s*([^\s;,]+)")


def _url_origin(url: str) -> str:
    return "git" if url.startswith("git+") else "url"


def from_requirements_txt(text: str) -> list[dict]:
    """Best-effort requirements.txt parser.

    Captures, with a non-registry `origin`:
      - `git+https://…#egg=name` VCS refs                → origin="git"
      - `http(s)://…#egg=name` direct archive URLs       → origin="url"
      - PEP 508 direct refs (`name @ <url>`)             → origin="git"/"url"
      - `-e`/`--editable` installs of the above          → same
    Lines that yield no package name (e.g. `-e ./local-path` with no #egg=)
    stay skipped, as do `-r` includes and other pip flags. The raw spec is
    kept as the row's version — there is no semver to clean on a URL ref.
    """
    deps = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip trailing comments only when whitespace precedes the '#' — a
        # bare split on '#' would eat the `#egg=` fragment of URL refs.
        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        if not line:
            continue

        editable = False
        if line.startswith(("-e ", "--editable ")):
            editable = True
            line = line.split(None, 1)[1].strip() if " " in line else ""
            if not line:
                continue

        if line.startswith("-"):
            # -r includes, --index-url, --hash and friends: not dependencies.
            continue

        if line.startswith(("git+", "http://", "https://")):
            egg = _EGG_RE.search(line)
            if not egg:
                unresolved()
                continue  # no resolvable name — skip (spec: nameless lines stay skipped)
            deps.append({
                "package":        egg.group(1),
                "version":        line,
                "version_source": "declared",
                "version_kind":   "declared_minimum",
                "origin":         _url_origin(line),
            })
            continue

        direct = _PEP508_DIRECT_RE.match(line)
        if direct:
            url = direct.group(2)
            deps.append({
                "package":        direct.group(1),
                "version":        url,
                "version_source": "declared",
                "version_kind":   "declared_minimum",
                "origin":         _url_origin(url),
            })
            continue

        if editable:
            # Editable local path ("-e ." / "-e ./pkg") — no name to extract.
            unresolved()
            continue

        m = _REQ_RE.match(line)
        if m:
            requirement = re.split(r";|\s+--|\s+\\", line[m.start(2):], maxsplit=1)[0].strip()
            exact = bool(re.fullmatch(r"={2,3}\s*[\w.+!-]+", requirement))
            dep = declared_dependency(m.group(1), requirement, m.group(3), exact=exact)
            if exact:
                dep["pinned"] = True
            deps.append(dep)
        else:
            name = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?", line.split(";")[0].strip())
            if name:
                unresolved(name.group(1))
            else:
                malformed()
    return deps


def from_pipfile_lock(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except Exception:
        return malformed()

    if not any(key in data for key in ("_meta", "default", "develop")):
        return malformed()

    # _meta.sources: [{"name": "pypi", "url": "https://pypi.org/simple", ...}].
    # Per-package `index` refs join against this by name. With exactly one
    # source declared, packages that omit `index` can only have come from it;
    # with several, an omitted index is ambiguous → no resolved_url.
    sources: dict[str, str] = {}
    meta_sources = ((data.get("_meta") or {}).get("sources") or [])
    for s in meta_sources:
        if isinstance(s, dict) and s.get("name") and s.get("url"):
            sources[s["name"]] = s["url"]
    sole_source_url = meta_sources[0].get("url") if (
        len(meta_sources) == 1 and isinstance(meta_sources[0], dict)) else None

    deps = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            if not isinstance(meta, dict):
                continue
            ver = (meta.get("version") or "").lstrip("=").strip()
            if name and ver:
                dep = {"package": name, "version": ver, "version_source": "resolved", "version_kind": "exact"}
                resolved_url = sources.get(meta.get("index") or "") or (
                    sole_source_url if "index" not in meta else None)
                if resolved_url:
                    dep["resolved_url"] = resolved_url
                if section == "develop":
                    dep["scope"] = "dev"
                deps.append(dep)
                continue
            # Version-less entries are VCS/path installs: {"git": url, "ref": …}
            # or {"path": "./pkg"} / {"file": url}. Captured as origin rows so
            # the confusion signals (S1 live, source timelines historical) see
            # them; the raw spec stands in as the version (npm/ruby precedent).
            if not name:
                continue
            if isinstance(meta.get("git"), str) and meta["git"]:
                deps.append({"package": name, "version": meta["git"],
                             "version_source": "resolved", "version_kind": "exact", "origin": "git",
                             "resolved_url": meta["git"]})
            elif isinstance(meta.get("path"), str) and meta["path"]:
                deps.append({"package": name, "version": meta["path"],
                             "version_source": "resolved", "version_kind": "exact", "origin": "path"})
            elif isinstance(meta.get("file"), str) and meta["file"]:
                deps.append({"package": name, "version": meta["file"],
                             "version_source": "resolved", "version_kind": "exact", "origin": "url",
                             "resolved_url": meta["file"]})
    return deps


def from_poetry_lock(text: str) -> list[dict]:
    deps = []
    for pkg in toml_packages(text, "package"):
        row = {"package": pkg["name"], "version": pkg["version"], "version_source": "resolved",
               "version_kind": "exact", "depends_on": list(pkg.get("dependencies", {}))}
        groups = pkg.get("groups")
        if pkg.get("category") == "dev" or (groups and "main" not in groups):
            row["scope"] = "dev"
        source = pkg.get("source")
        if source is None:
            row["resolved_url"] = PYPI_DEFAULT_INDEX_URL
        else:
            kind = source.get("type")
            if kind in ("directory", "file"):
                row["origin"] = "path"
            else:
                if kind in ("git", "url"):
                    row["origin"] = kind
                if source.get("url"):
                    row["resolved_url"] = source["url"]
        deps.append(row)
    return deps


# ---- declared-dependency manifests (setup.py / setup.cfg / pyproject.toml) ----
#
# These record what a project ASKS for, not what got installed. Their value is
# twofold: OSV coverage for repos with no lockfile, and marking a package as a
# direct dependency (dependency_scope / the reachability graph's roots). All
# rows are version_source "declared"; a bare name with no version specifier is
# skipped, matching from_requirements_txt.

def _pep508_rows(specs: list[str], scope: str | None = None) -> list[dict]:
    rows = from_requirements_txt("\n".join(s for s in specs if isinstance(s, str)))
    if scope:
        for r in rows:
            r["scope"] = scope
    return rows


def _str_list(node, assigns: dict) -> list[str]:
    """Literal list/tuple of strings from an AST node, following one level of
    module-level name assignment (install_requires=REQUIRES)."""
    import ast
    if isinstance(node, ast.Name) and node.id in assigns:
        node = assigns[node.id]
    if isinstance(node, (ast.List, ast.Tuple)):
        values = [e.value for e in node.elts
                  if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        if len(values) != len(node.elts):
            unresolved()
        return values
    unresolved()
    return []


def from_setup_py(text: str) -> list[dict]:
    """setup.py — install_requires / extras_require / tests_require, read
    statically from the AST (the file is NEVER executed). Only literal lists
    (or a module-level name bound to one) are understood; anything computed
    at runtime (reading requirements.txt, list comprehensions) is skipped."""
    import ast
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return malformed()
    assigns = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                and isinstance(stmt.targets[0], ast.Name):
            assigns[stmt.targets[0].id] = stmt.value
    deps: list[dict] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
        if name != "setup":
            continue
        for kw in node.keywords:
            if kw.arg == "install_requires":
                deps += _pep508_rows(_str_list(kw.value, assigns))
            elif kw.arg == "tests_require":
                deps += _pep508_rows(_str_list(kw.value, assigns), scope="dev")
            elif kw.arg == "extras_require":
                val = assigns.get(kw.value.id, kw.value) if isinstance(kw.value, ast.Name) else kw.value
                if isinstance(val, ast.Dict):
                    for v in val.values:
                        deps += _pep508_rows(_str_list(v, assigns))
    return deps


def from_setup_cfg(text: str) -> list[dict]:
    """setup.cfg — [options] install_requires / tests_require and
    [options.extras_require] (one requirement per line)."""
    import configparser
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read_string(text)
    except configparser.Error:
        return malformed()
    def lines(section: str, key: str) -> list[str]:
        if not cp.has_option(section, key):
            return []
        return [l.strip() for l in cp.get(section, key).splitlines() if l.strip()]
    deps = _pep508_rows(lines("options", "install_requires"))
    deps += _pep508_rows(lines("options", "tests_require"), scope="dev")
    if cp.has_section("options.extras_require"):
        for key in cp.options("options.extras_require"):
            deps += _pep508_rows(lines("options.extras_require", key))
    return deps


def _poetry_rows(table: dict, scope: str | None = None) -> list[dict]:
    rows = []
    for name, spec in (table or {}).items():
        if name.lower() == "python":
            continue
        if isinstance(spec, dict):
            if spec.get("git") or spec.get("path") or spec.get("url"):
                src = spec.get("git") or spec.get("path") or spec.get("url")
                origin = "git" if spec.get("git") else "path" if spec.get("path") else "url"
                row = {"package": name, "version": src, "version_source": "declared", "version_kind": "declared_minimum", "origin": origin}
                if spec.get("version"):
                    row["requirement"] = spec["version"]
                if scope:
                    row["scope"] = scope
                rows.append(row)
                continue
            spec = spec.get("version", "")
        if not isinstance(spec, str):
            continue
        ver = clean_declared_version(spec.split(",")[0])
        if not ver or ver == "*":
            unresolved(name)
            continue
        row = declared_dependency(name, spec, ver, exact=bool(re.fullmatch(r"={0,2}\d+(?:\.\d+)*(?:[abrc.-]+\d+)?(?:\+[\w.-]+)?", spec)))
        if scope:
            row["scope"] = scope
        rows.append(row)
    return rows


def from_pyproject_toml(text: str) -> list[dict]:
    """pyproject.toml — PEP 621 [project] dependencies / optional-dependencies,
    PEP 735 [dependency-groups] (dev scope), and Poetry's
    [tool.poetry.dependencies] / [tool.poetry.group.*.dependencies] /
    [tool.poetry.dev-dependencies]."""
    try:
        data = tomllib.loads(text)
    except Exception:
        return malformed()
    deps: list[dict] = []
    project = data.get("project") or {}
    if "dependencies" in project.get("dynamic", []):
        unresolved()
    deps += _pep508_rows(project.get("dependencies") or [])
    for extra in (project.get("optional-dependencies") or {}).values():
        deps += _pep508_rows(extra or [])
    for group in (data.get("dependency-groups") or {}).values():
        deps += _pep508_rows([g for g in (group or []) if isinstance(g, str)], scope="dev")
    poetry = (data.get("tool") or {}).get("poetry") or {}
    deps += _poetry_rows(poetry.get("dependencies"))
    deps += _poetry_rows(poetry.get("dev-dependencies"), scope="dev")
    for gname, group in (poetry.get("group") or {}).items():
        scope = None if gname == "main" else "dev"
        deps += _poetry_rows((group or {}).get("dependencies"), scope=scope)
    return deps
