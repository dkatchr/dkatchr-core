"""npm: package.json, package-lock.json (v1+v2/v3), yarn.lock (v1+Berry), pnpm-lock.yaml (v5/v6/v9).

Dependency `origin` (dependency-confusion signal): parsers set an optional
"origin" key on dep dicts — "path" | "git" | "workspace" | "url" — when the
declared spec / lockfile resolution points somewhere other than a registry.
Absent origin means "registry" (the default the inventory layer materializes).
Non-registry rows keep the RAW spec as their version (there is no meaningful
semver to clean), and are excluded from OSV queries by the enrichment layer.

Lockfile rows include a recorded registry or artifact URL if available.
Berry npm locators and pnpm integrity hashes alone do not identify a host.

Dependency `depends_on` (dependency-graph reachability): every LOCKFILE parser
attaches the names each package depends on (dependencies + optional + peer —
over-approximated edges can only over-flag). Edges are collected per package
NAME across all entries/versions of that name, matching the name-level graph
the reachability core builds. package.json is a declaration, not a resolved
graph, so its rows carry no `depends_on` (= edges unknown).
"""

import json
import re

import yaml

try:
    from yaml import CBaseLoader as LockfileLoader
except ImportError:  # PyYAML builds without libyaml
    from yaml import BaseLoader as LockfileLoader

from dkatchr.parsers._diagnostics import malformed, unresolved
from dkatchr.parsers._common import clean_declared_version, declared_dependency, mark_dev_closure

# npm (hosted-git-info) installs https://github.com/owner/repo[#ref] — and the
# GitLab / Bitbucket equivalents — from git. Any longer path (an /archive/
# tarball, a release asset) is a plain URL download.
_HOSTED_GIT_REPO = re.compile(
    r"^https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/[\w.-]+/[\w.-]+/?$", re.I)


def _declared_spec_origin(spec: str) -> str | None:
    """Classify a package.json / yarn descriptor spec string.

    Returns "path" | "workspace" | "git" | "url", or None for a plain registry
    semver spec (or anything ambiguous — ambiguity defaults to registry)."""
    s = (spec or "").strip()
    if s.startswith(("file:", "link:", "portal:")):
        return "path"
    if s.startswith("workspace:"):
        return "workspace"
    if s.startswith(("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:")):
        return "git"
    if s.startswith(("http://", "https://")):
        base = s.split("#", 1)[0]
        return "git" if base.endswith(".git") or _HOSTED_GIT_REPO.match(base) else "url"
    if re.match(r"^[a-z][a-z\d+.-]*:", s, re.I) and not s.startswith("npm:"):
        return "unknown"
    return None


def from_package_json(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except Exception:
        return malformed()
    deps = []
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, ver in (data.get(section) or {}).items():
            if not isinstance(ver, str) or not ver:
                continue
            origin = _declared_spec_origin(ver)
            cleaned = ver if origin else clean_declared_version(ver)
            if not cleaned:
                unresolved(name)
                continue
            exact = bool(re.fullmatch(r"[=v]?\s*\d+\.\d+\.\d+(?:[-+][\w.+-]+)?", ver))
            dep = declared_dependency(name, ver, cleaned, exact=exact)
            if origin:
                dep["origin"] = origin
            if section == "devDependencies":
                dep["scope"] = "dev"
            deps.append(dep)
    return deps


_EDGE_SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies")


def _attach_edges(deps: list[dict], edges: dict[str, set[str]]) -> list[dict]:
    """Set `depends_on` on every row from the per-name edge map (known = [])."""
    for dep in deps:
        dep["depends_on"] = sorted(edges.get(dep["package"], set()))
    return deps


def from_package_lock(text: str) -> list[dict]:
    """Handle package-lock.json v1 (npm 5/6) and v2/v3 (npm 7+)."""
    try:
        data = json.loads(text)
    except Exception:
        return malformed()

    deps: list[dict] = []
    edges: dict[str, set[str]] = {}
    if not any(key in data for key in ("lockfileVersion", "dependencies", "packages")):
        return malformed()
    lock_version = data.get("lockfileVersion", 1)

    if lock_version not in (1, 2, 3):
        return malformed()
    if lock_version >= 2 and "packages" not in data and "dependencies" not in data:
        return malformed()
    if lock_version >= 2 and "packages" in data:
        # v2/v3: keys are "" (root), "node_modules/pkg",
        # "node_modules/a/node_modules/b" for nested packages, or a bare
        # in-repo path like "packages/foo" for workspace members.
        for key, meta in data["packages"].items():
            if not key:
                continue
            if not isinstance(meta, dict):
                malformed()
                continue
            origin = None
            if "node_modules/" not in key:
                # Workspace member — an in-repo package, not a registry install.
                # Its real name lives in meta["name"] (the key is its path).
                origin = "workspace"
                name = meta.get("name") or key
            else:
                parts = key.split("node_modules/")
                name = parts[-1].strip("/") if parts else key
                # Origin from the entry's `resolved` field: file:/git+ prefixes
                # are non-registry; a registry tarball URL (or absent) is not.
                resolved = meta.get("resolved")
                if isinstance(resolved, str):
                    if resolved.startswith("file:"):
                        origin = "path"
                    elif resolved.startswith(("git+", "git://")):
                        origin = "git"
                if meta.get("link") is True:
                    origin = "workspace"
            ver = meta.get("version", "")
            if name:
                bucket = edges.setdefault(name, set())
                for sec in _EDGE_SECTIONS:
                    if isinstance(meta.get(sec), dict):
                        bucket.update(meta[sec].keys())
            if name and (ver or origin):
                # Version-less non-registry entries keep their raw spec: the
                # resolved URL when one exists, else the workspace path (key).
                resolved = meta.get("resolved")
                fallback = resolved if (isinstance(resolved, str) and resolved) else key
                dep = {"package": name, "version": ver or fallback,
                       "version_source": "resolved", "version_kind": "exact"}
                if origin:
                    dep["origin"] = origin
                if isinstance(resolved, str) and resolved:
                    dep["resolved_url"] = resolved
                # npm marks a package installed ONLY for development "dev":
                # true ("devOptional" = needed by both dev and optional trees,
                # so not dev-only).
                if meta.get("dev") is True:
                    dep["scope"] = "dev"
                deps.append(dep)
            else:
                malformed()
    else:
        # v1: flat "dependencies" dict, may have nested "dependencies" inside each entry.
        def _walk(obj: dict) -> None:
            for name, meta in obj.items():
                if not isinstance(meta, dict):
                    malformed()
                    continue
                ver = meta.get("version", "")
                bucket = edges.setdefault(name, set())
                if isinstance(meta.get("requires"), dict):
                    bucket.update(meta["requires"].keys())
                if ver:
                    dep = {"package": name, "version": ver, "version_source": "resolved", "version_kind": "exact"}
                    resolved = meta.get("resolved")
                    origin = _declared_spec_origin(ver)
                    if origin:
                        dep["origin"] = origin
                    if isinstance(resolved, str) and resolved:
                        dep["resolved_url"] = resolved
                    if meta.get("dev") is True:
                        dep["scope"] = "dev"
                    deps.append(dep)
                else:
                    malformed()
                nested = meta.get("dependencies")
                if isinstance(nested, dict):
                    _walk(nested)
        _walk(data.get("dependencies") or {})

    return _attach_edges(deps, edges)


# Inside a yarn.lock entry: a `dependencies:` / `optionalDependencies:` /
# `peerDependencies:` header, then deeper-indented `name "range"` (v1) or
# `name: range` (Berry) lines. The name may be quoted ("@scope/pkg").
_YARN_EDGE_HEADER = re.compile(r"^(\s+)(dependencies|optionalDependencies|peerDependencies):\s*$")
_YARN_EDGE_LINE = re.compile(r'^\s+"?(@?[^"\s:]+)"?:?\s')


def _yarn_entry_names(header: str) -> list[str]:
    names = []
    for part in header.rstrip(":").split(","):
        spec = part.strip().strip('"')
        if not spec:
            continue
        at = spec.find("@", 1)   # skip a leading scope '@'
        name = spec[:at] if at > 0 else spec
        if name and name not in names:
            names.append(name)
    return names


def _yarn_edges(text: str) -> dict[str, set[str]]:
    """Per-package-name dependency edges for both yarn.lock formats."""
    edges: dict[str, set[str]] = {}
    for stanza in re.split(r"\n{2,}", text):
        lines = stanza.strip("\n").splitlines()
        if not lines or lines[0].startswith(("#", "__metadata")) or lines[0][:1].isspace():
            continue
        owners = _yarn_entry_names(lines[0])
        found: set[str] = set()
        in_section_indent = None
        for line in lines[1:]:
            h = _YARN_EDGE_HEADER.match(line)
            if h:
                in_section_indent = len(h.group(1))
                continue
            if in_section_indent is None:
                continue
            indent = len(line) - len(line.lstrip())
            if indent <= in_section_indent:
                in_section_indent = None
                continue
            m = _YARN_EDGE_LINE.match(line)
            if m:
                found.add(m.group(1))
        for owner in owners:
            edges.setdefault(owner, set()).update(found)
    return edges


def from_yarn_lock(text: str) -> list[dict]:
    """Handles both classic (v1) and Berry (v2+) formats."""
    if re.search(r"^__metadata:", text, re.MULTILINE):
        rows = []
        data = yaml.load(text, Loader=LockfileLoader)
        for descriptor, meta in data.items():
            if descriptor == "__metadata":
                continue
            locator = meta.get("resolution") or descriptor.split(",")[0]
            name, spec = _locator(locator.strip())
            if not meta.get("version"):
                malformed()
                continue
            origin = _declared_spec_origin(spec)
            row = {"package": name, "version": meta["version"], "version_source": "lockfile",
                   "origin": origin or "registry", "version_kind": "exact",
                   "depends_on": sorted({n for sec in _EDGE_SECTIONS for n in meta.get(sec, {})})}
            if spec.startswith(("http://", "https://", "git+", "git://")):
                row["resolved_url"] = spec
            rows.append(row)
        return rows
    rows = _from_yarn_lock_rows(text)
    if not rows and any(line.strip() and not line.startswith("#") for line in text.splitlines()):
        return malformed()
    return _attach_edges(rows, _yarn_edges(text))


def _from_yarn_lock_rows(text: str) -> list[dict]:
    deps: list[dict] = []
    # Classic v1 format:
    #   "lodash@^4.17.4", "lodash@^4.17.11":
    #     version "4.17.21"
    #     resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#…"
    name_re     = re.compile(r'"?(@?[^@",\s]+)@([^",]*)')
    version_re  = re.compile(r'^\s+version\s+"([^"]+)"')
    resolved_re = re.compile(r'^\s+resolved\s+"([^"]+)"')

    for stanza in re.split(r"\n{2,}", text):
        lines = stanza.strip().splitlines()
        if len(lines) < 2:
            continue
        header = lines[0]
        if header.startswith("#") or header.startswith("__metadata"):
            continue
        ver = None
        resolved_url = None
        for line in lines[1:]:
            m = version_re.match(line)
            if m and ver is None:
                ver = m.group(1)
                continue
            rm = resolved_re.match(line)
            if rm and resolved_url is None:
                resolved_url = rm.group(1)
        if not ver:
            continue
        seen_in_stanza: set[str] = set()
        for nm in name_re.finditer(header):
            name = nm.group(1).strip('"').strip()
            if name and name not in seen_in_stanza:
                seen_in_stanza.add(name)
                dep = {"package": name, "version": ver, "version_source": "resolved", "version_kind": "exact"}
                origin = _declared_spec_origin(nm.group(2))
                if origin:
                    dep["origin"] = origin
                if resolved_url:
                    dep["resolved_url"] = resolved_url
                deps.append(dep)
    return deps


def _pnpm_key_name(key: str) -> str | None:
    """Package name from a pnpm packages/snapshots key across v5/v6/v9:
    '/lodash/4.17.21', '/@s/p/1.0.0' (v5); '/lodash@4.17.21', '@s/p@1.0.0',
    "'@s/p@1.0.0(peer@2.0.0)'" (v6/v9)."""
    k = key.strip().strip("'\"").split("(", 1)[0].lstrip("/")
    if not k:
        return None
    at = k.rfind("@")
    if at > 0:                       # v6/v9: name@version
        return k[:at]
    parts = k.split("/")             # v5: name/version or @scope/name/version
    if len(parts) >= 2:
        return "/".join(parts[:-1])
    return None


def _pnpm_edges(text: str) -> dict[str, set[str]]:
    edges: dict[str, set[str]] = {}
    section = None
    owner = None
    in_deps = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            section = line.rstrip(":").strip()
            owner, in_deps = None, False
            continue
        if section not in ("packages", "snapshots"):
            continue
        if indent == 2 and line.rstrip().endswith(":"):
            owner = _pnpm_key_name(line.strip()[:-1])
            if owner:
                edges.setdefault(owner, set())
            in_deps = False
            continue
        if indent == 4:
            in_deps = line.strip().rstrip(":") in _EDGE_SECTIONS
            continue
        if indent >= 6 and in_deps and owner:
            name = line.strip().split(":", 1)[0].strip().strip("'\"")
            if name:
                edges[owner].add(name)
    return edges


def from_pnpm_lock(text: str) -> list[dict]:
    """Supports v5 (pnpm 6), v6 (pnpm 7/8), v9 (pnpm 9)."""
    doc = yaml.load(text, Loader=LockfileLoader)
    if not isinstance(doc, dict) or "lockfileVersion" not in doc:
        return malformed()
    if doc["lockfileVersion"].split(".")[0] == "9":
        return _pnpm_v9(doc)
    if doc["lockfileVersion"].split(".")[0] not in ("5", "6"):
        return malformed()
    return _attach_edges(_from_pnpm_lock_rows(text), _pnpm_edges(text))


def _from_pnpm_lock_rows(text: str) -> list[dict]:
    deps: list[dict] = []
    seen: set[tuple] = set()

    def _add(name: str, ver: str) -> None:
        key = (name, ver)
        if key not in seen:
            seen.add(key)
            deps.append({"package": name, "version": ver, "version_source": "resolved", "version_kind": "exact"})

    # v5: /lodash/4.17.21:  or  /@scope/pkg/1.0.0:
    # Keys sit under `packages:` indented by 2 spaces in real lockfiles; the
    # old `^/` anchor never matched them (every v5/v6 lockfile parsed empty).
    v5 = re.compile(r"^[ \t]*/(@?[^/\n]+(?:/@?[^/\n]+)?)/(\d[^:\s(]*)(?:\([^\n]*\))?:", re.MULTILINE)
    for m in v5.finditer(text):
        _add(m.group(1), m.group(2))

    # v6: /lodash@4.17.21:  or  /@scope/pkg@1.0.0:
    # A trailing peer-dependency suffix "(debug@4.3.4)" may sit before the ':'.
    v6 = re.compile(r"^[ \t]*/(@?[^@/\n]+(?:/@?[^@/\n]+)?)@(\d[^:\s(]*)(?:\([^\n]*\))?:", re.MULTILINE)
    for m in v6.finditer(text):
        _add(m.group(1), m.group(2))

    return deps


def _locator(value):
    at = value.find("@", 1)  # skip leading @ in a scoped package
    if at < 1 or at == len(value) - 1:
        raise ValueError("Invalid package locator")
    return value[:at], value[at + 1:]


def _pnpm_v9(doc):
    snapshots = doc.get("snapshots", {})
    edges = {}
    for locator, meta in snapshots.items():
        key = locator.split("(", 1)[0]
        edges.setdefault(key, set()).update(n for sec in _EDGE_SECTIONS for n in meta.get(sec, {}))
    rows = []
    for locator, meta in doc.get("packages", {}).items():
        name, spec = _locator(locator)
        resolution = meta.get("resolution", {})
        origin = _declared_spec_origin(spec)
        if resolution.get("type") == "git":
            origin = "git"
        url = resolution.get("tarball") or resolution.get("repo")
        if not url and spec.startswith(("https://", "http://", "git+")):
            url = spec
        row = {"package": name, "version": meta.get("version") or spec,
               "origin": origin or "registry", "version_source": "lockfile", "version_kind": "exact"}
        if locator in edges:
            row["depends_on"] = sorted(edges[locator] | set(meta.get("peerDependencies", {})))
        if url:
            row["resolved_url"] = url
        rows.append(row)
    if all("depends_on" in row for row in rows):
        _mark_workspace_dev(rows, doc.get("importers", {}))
    return rows


def from_shrinkwrap(text: str) -> list[dict]:
    rows = from_package_lock(text)
    for row in rows:
        row["version_source"] = "lockfile"
        row.setdefault("origin", "registry")
    return rows


def _mark_workspace_dev(rows, workspaces):
    runtime, dev = set(), set()
    for workspace in workspaces.values():
        runtime.update(name for sec in _EDGE_SECTIONS for name in workspace.get(sec, {}))
        dev.update(workspace.get("devDependencies", {}))
    mark_dev_closure(rows, runtime, dev)


# Match string tokens first so comment markers and commas inside strings
# (especially https:// URLs) survive both JSONC normalization passes.
_JSON_STRING = r'"(?:\\.|[^"\\])*"'
_JSON_COMMENTS = re.compile(_JSON_STRING + r"|//[^\n]*|/\*.*?\*/", re.DOTALL)
_JSON_COMMAS = re.compile(_JSON_STRING + r"|,(?=\s*[}\]])")


def from_bun_lock(text: str) -> list[dict]:
    text = _JSON_COMMENTS.sub(lambda m: m[0] if m[0][0] == '"' else " ", text)
    doc = json.loads(_JSON_COMMAS.sub(lambda m: "" if m[0] == "," else m[0], text))
    if doc.get("lockfileVersion", 1) not in (0, 1):
        return malformed()
    rows = []
    workspaces = doc.get("workspaces", {})
    for entry in doc["packages"].values():
        if not isinstance(entry, list) or not entry:
            malformed()
            continue
        name, spec = _locator(entry[0])
        origin = _declared_spec_origin(spec)
        meta = next((item for item in entry[1:] if isinstance(item, dict)), {})
        if origin == "workspace":
            meta = workspaces.get(spec.removeprefix("workspace:"), meta)
        url = next((item for item in entry[1:] if isinstance(item, str)
                    and item.startswith(("https://", "http://", "git+"))), None)
        if not url and spec.startswith(("https://", "http://", "git+")):
            url = spec
        if not origin and not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.+-]+)?", spec):
            unresolved(name)
            continue
        row = {"package": name, "version": meta.get("version") or spec, "version_source": "lockfile",
               "version_kind": "exact", "origin": origin or "registry",
               "depends_on": sorted({n for sec in _EDGE_SECTIONS for n in meta.get(sec, {})})}
        if url:
            row["resolved_url"] = url
        rows.append(row)
    _mark_workspace_dev(rows, workspaces)
    return rows


def from_bun_lockb(_content):
    unresolved()
    return []
