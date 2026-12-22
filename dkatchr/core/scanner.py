"""
Scanner — orchestrates per-repo work.

MOVED FROM: dkatchr/scanner.py
WHY: It's pure orchestration logic — given a repo dict, cache, and GitHub
client, produce an inventory + rule-matched rows. It doesn't know about
argparse, CSV files, threading pools, or the database. Belongs in core/.

Scanner.scan_repo(repo) does one repo end-to-end:
  - SHA check
  - Cache lookup
  - Tree fetch + manifest extraction (on miss)
  - Cache write
  - Apply rules → CSV-shaped rows

The result dict is consumed by:
  - the CLI runner (cli/run.py), which writes CSV
  - the web ScanRunner (web/services/scan_runner.py), which writes SQLite

Both pass an optional `on_progress` callback so long-running scans can
emit fine-grained UI events.
"""

import os
from typing import Callable

from dkatchr.clients.github import GitHubClient, IncompleteTree
from dkatchr.clients.maven_pom import MavenPomClient
from dkatchr.config import DEFAULT_CACHE_DIR
from dkatchr.core.coverage import InventoryCoverage
from dkatchr.core.inventory import (
    dedupe_inventory,
    propagate_dev_scope,
    prefer_cargo_lock,
    extract_file_inventory,
    extract_project_inventory,
)
from dkatchr.core.rules import apply_rules
from dkatchr.core.runtime_inventory import expand_image_runtimes
from dkatchr.core.transitive import expand_transitive
from dkatchr.logger import log, repo_log
from dkatchr.manifest_text import decode_manifest, manifest_text
from dkatchr.parsers import manifest_handler, project_format
from dkatchr.parsers._diagnostics import collect_issues
from dkatchr.parsers.runtime import extract_runtime_inventory, is_runtime_source
from dkatchr.storage.inventory_cache import InventoryCache

# Callback signature: progress({"phase": str, ...}) — emit liveness/progress
# events from inside scan_repo. Used by the web layer to push fine-grained
# updates over WebSocket so big repos don't look frozen.
ProgressCb = Callable[[dict], None] | None


class Scanner:
    def __init__(
        self,
        github: GitHubClient,
        cache: InventoryCache,
        package_config: dict,
        transitive_resolver=None,
        image_resolver=None,
        maven_pom_client=None,
    ) -> None:
        self.github         = github
        self.cache          = cache
        self.package_config = package_config
        # Optional TransitiveResolver: adds the packages that direct
        # dependencies of lockfile-less manifests pull in. None = off.
        self.transitive     = transitive_resolver
        # Optional ImageTagResolver: resolves floating public base-image tags
        # (FROM ruby:3.2) to the runtime version they ship today. None = the
        # tag text is used (reported at its minimum version).
        self.image_resolver = image_resolver
        self.maven_poms = maven_pom_client or MavenPomClient(getattr(cache, "cache_dir", DEFAULT_CACHE_DIR))

    def _manifests_from_tarball(self, repo: dict, sha: str, manifest_blobs: list[dict],
                                on_progress: ProgressCb) -> dict[str, str]:
        """{path: text} for the manifests, read from ONE repo tarball when the
        repo has at least SCAN_TARBALL_MIN_MANIFESTS of them and is under
        SCAN_TARBALL_MAX_REPO_KB; {} otherwise or on any failure (the caller
        then fetches per file). Streamed: only manifest members are read."""
        import tarfile

        from dkatchr.config import (
            SCAN_TARBALL_MAX_MANIFEST_BYTES,
            SCAN_TARBALL_MAX_REPO_KB,
            SCAN_TARBALL_MIN_MANIFESTS,
        )
        full_name = repo["full_name"]
        size_kb = repo.get("size")
        if (len(manifest_blobs) < SCAN_TARBALL_MIN_MANIFESTS
                or not isinstance(size_kb, int) or size_kb > SCAN_TARBALL_MAX_REPO_KB):
            return {}
        wanted = {n.get("path", "") for n in manifest_blobs}
        if on_progress:
            on_progress({"phase": "manifests_tarball", "full_name": full_name,
                         "total": len(wanted), "repo_kb": size_kb})
        out: dict[str, str] = {}
        try:
            stream, reason = self.github.open_repo_tarball_stream(full_name, ref=sha)
            if stream is None:
                log(f"    [!] {full_name}: manifest tarball unavailable ({reason}); fetching per file")
                return {}
            with stream, tarfile.open(fileobj=stream, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    # Members are "<owner>-<repo>-<sha>/<path>".
                    path = member.name.split("/", 1)[1] if "/" in member.name else ""
                    if path not in wanted or member.size > SCAN_TARBALL_MAX_MANIFEST_BYTES:
                        continue
                    fh = tar.extractfile(member)
                    if fh is not None:
                        try:
                            out[path] = decode_manifest(fh.read())
                        except UnicodeDecodeError:
                            continue  # retry this member via the contents API
                    if len(out) == len(wanted):
                        break
        except Exception as e:
            log(f"    [!] {full_name}: manifest tarball failed ({e}); fetching the rest per file")
        repo_log(f"    {full_name}: {len(out)}/{len(wanted)} manifests from the tarball")
        return out

    def scan_repo(self, repo: dict, prefix: str, full_rescan: bool,
                   on_progress: ProgressCb = None) -> dict:
        """
        Returns:
          {
            full_name:  str,
            skipped:    bool,
            rows:       list[dict],   # rule-matched CSV rows
            inventory:  list[dict],   # full inventory (for OSV pass)
            tree_complete: bool,
            empty_manifests: list[str],  # successfully read, zero rows
            unreadable_manifests: list[dict],
            unresolved_projects: list[dict],  # path, ecosystem, reason
            from_cache: bool,
            sha:        str | None,
            error:      str | None,
          }
        """
        owner     = repo["owner"]["login"]
        name      = repo["name"]
        full_name = repo["full_name"]
        branch    = repo.get("default_branch")

        result: dict = {
            "full_name":  full_name,
            "skipped":    False,
            "rows":       [],
            "inventory":  [],
            "from_cache": False,
            "sha":        None,
            "tree_complete": False,
            "empty_manifests": [],
            "unreadable_manifests": [],
            "unresolved_projects": [],
            "error":      None,
        }

        if repo.get("archived"):
            repo_log(f"{prefix} Skip (archived): {full_name}")
            result["skipped"] = True
            return result
        if not branch:
            repo_log(f"{prefix} Skip (no default branch): {full_name}")
            result["skipped"] = True
            return result

        repo_log(f"{prefix} {full_name} @ {branch}")

        if on_progress:
            on_progress({"phase": "branch_sha", "full_name": full_name})

        try:
            sha = self.github.get_branch_sha(owner, name, branch)
        except Exception as e:
            log(f"    [!] {full_name}: could not get branch SHA ({type(e).__name__})")
            result["error"] = type(e).__name__
            return result
        result["sha"] = sha

        # Cache lookup
        inventory: list[dict] | None = None
        if not full_rescan:
            cached = self.cache.read_entry(owner, name)
            if (cached and cached.get("sha") == sha and cached["tree_complete"]
                    and not cached["unreadable_manifests"]
                    and not any(p["reason"] == "no_resolved_version" for p in cached["unresolved_projects"])):
                inventory = cached["deps"]
                result.update(tree_complete=True, empty_manifests=cached["empty_manifests"],
                              unresolved_projects=cached["unresolved_projects"])
                result["from_cache"] = True

        # Cold path — fetch tree + manifests
        if inventory is None:
            if on_progress:
                on_progress({"phase": "tree_fetch", "full_name": full_name})
            try:
                tree = self.github.get_repo_tree(owner, name, sha)
                result["tree_complete"] = True
            except IncompleteTree as exc:
                tree = exc.entries
                repo_log("    [!] GitHub subtree recovery incomplete")
            except Exception as e:
                log(f"    [!] {full_name}: could not get repo tree ({type(e).__name__})")
                result["error"] = type(e).__name__
                return result

            # Collect manifest blobs first so we know the total upfront —
            # gives the UI a denominator and lets us emit % progress.
            manifest_blobs = [
                n for n in tree
                if n.get("type") == "blob"
                and (manifest_handler(os.path.basename(n.get("path", ""))) is not None
                     or project_format(n.get("path", ""))
                     or is_runtime_source(n.get("path", "")))
            ]
            coverage = InventoryCoverage()
            coverage.check_package_locks(tree)
            total_manifests = len(manifest_blobs)
            if on_progress:
                on_progress({"phase": "manifests_found", "full_name": full_name,
                              "total": total_manifests})

            inventory = []
            projects = {}
            retry = False
            # Monorepos: one tarball instead of hundreds of contents-API calls.
            readable = [n for n in manifest_blobs if os.path.basename(n["path"]) != "bun.lockb"]
            prefetched = self._manifests_from_tarball(repo, sha, readable, on_progress)
            for i, node in enumerate(manifest_blobs, 1):
                path = node["path"]
                filename = os.path.basename(path)
                fmt = project_format(path)
                if filename == "bun.lockb":
                    coverage.project(path, "unsupported_binary_lockfile")
                else:
                    try:
                        content = prefetched.get(path)
                        if content is None:
                            content = self.github.fetch_file(owner, name, path, sha)
                        if content == "" and node.get("size", 0) > 0:
                            raise ValueError("Missing file contents")
                        if content is not None:
                            content = manifest_text(content)
                    except Exception:
                        content = None

                    if content is None:
                        coverage.failed(path, "fetch_failed")
                        if fmt:
                            projects.setdefault(fmt, {})[path] = None
                    elif not content:
                        coverage.empty.add(path)
                    else:
                        with collect_issues() as issues:
                            if fmt:
                                projects.setdefault(fmt, {})[path] = content
                            else:
                                inventory.extend(extract_file_inventory(path, content))
                            inventory.extend(extract_runtime_inventory(path, content))
                        coverage.parsed(path, issues)
                if on_progress and (i % 5 == 0 or i == total_manifests):
                    on_progress({"phase": "fetching_manifests", "full_name": full_name,
                                 "fetched": i, "total": total_manifests})

            def project_progress(event):
                if on_progress:
                    on_progress({**event, "full_name": full_name})

            def get_pom(group, artifact, version):
                nonlocal retry
                project_progress({"phase": "resolving_maven_pom"})
                try:
                    pom = self.maven_poms.get_pom(group, artifact, version)
                except Exception:
                    pom = None
                if pom is None:
                    retry = True
                return pom

            inventory.extend(extract_project_inventory(projects, get_pom, coverage.parsed, project_progress))

            inventory = prefer_cargo_lock(inventory)
            if self.transitive is not None and inventory:
                from dkatchr.config import TRANSITIVE_MAX_ROOTS_PER_REPO

                def _tp(p: dict) -> None:
                    if on_progress:
                        on_progress({**p, "full_name": full_name})
                try:
                    extra = expand_transitive(
                        inventory, self.transitive.get_graph,
                        self.transitive.SUPPORTED_ECOSYSTEMS,
                        TRANSITIVE_MAX_ROOTS_PER_REPO, on_progress=_tp)
                    if extra:
                        repo_log(f"    {full_name}: +{len(extra)} transitive dependencies")
                    inventory.extend(extra)
                except Exception as e:
                    log(f"    [!] {full_name}: transitive resolution failed: {e}")

            try:
                resolve = self.image_resolver.resolve if self.image_resolver is not None else None
                inventory.extend(expand_image_runtimes(inventory, resolve))
            except Exception as e:
                log(f"    [!] {full_name}: container image runtime expansion failed: {e}")

            try:
                propagate_dev_scope(inventory)
            except Exception as e:
                log(f"    [!] {full_name}: dev-scope propagation failed: {e}")

            fields = coverage.finish(inventory)
            result.update(fields)
            try:
                if retry:
                    fields["retry"] = True
                self.cache.write(owner, name, inventory, sha=sha,
                                 tree_complete=result["tree_complete"], **fields)
            except Exception as e:
                log(f"    [!] {full_name}: cache write error: {e}")

        # Collapse duplicates — applies to BOTH cache-hit and cold paths so
        # stale caches written before this fix get cleaned on read.
        inventory = dedupe_inventory(inventory)

        rows = apply_rules(inventory, self.package_config, full_name)
        vuln = sum(1 for r in rows if r.get("status") == "vulnerable")
        tag  = "[CACHE]" if result["from_cache"] else "       "
        repo_log(f"    {tag} {full_name}: inventory={len(inventory)}, rule_hits={len(rows)}, rule_vulnerable={vuln}")

        result["rows"]      = rows
        result["inventory"] = inventory
        return result
