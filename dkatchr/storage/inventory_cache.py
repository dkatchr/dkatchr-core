"""
Per-repo inventory cache.

MOVED FROM: dkatchr/inventory_cache.py
WHY: It's local filesystem storage — belongs in storage/, separated from
both the network clients and the business logic that uses it.

Two on-disk pieces:
  index.json                  — {full_name: {sha: ...}} — cache key
  {owner}__{repo}.json        — {schema: int, deps: [...]} — full inventory

Cache key is the commit SHA. If sha matches, we can reuse the inventory and
skip the tree+manifest fetches entirely. Cache is rule-agnostic: rules apply
at read time, so swapping rule sets costs zero API calls.
"""

import json
import os
import re
import tempfile
import threading

from dkatchr.config import CACHE_SCHEMA


class InventoryCache:
    def __init__(self, cache_dir: str) -> None:
        self.cache_dir   = cache_dir
        self.index_path  = os.path.join(cache_dir, "index.json")
        self._lock       = threading.Lock()
        os.makedirs(cache_dir, exist_ok=True)
        self.index: dict = self._load_index()

    # ---- index ----------------------------------------------------------

    def _load_index(self) -> dict:
        if not os.path.exists(self.index_path):
            return {}
        try:
            with open(self.index_path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def save_index(self) -> None:
        with self._lock:
            tmp = self.index_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.index, f, indent=2)
            os.replace(tmp, self.index_path)

    def get_index_sha(self, full_name: str) -> str | None:
        entry = self.index.get(full_name) or {}
        return entry.get("sha")

    def update_index(self, full_name: str, sha: str) -> None:
        with self._lock:
            self.index[full_name] = {"sha": sha}

    # ---- per-repo files -------------------------------------------------

    def repo_path(self, owner: str, repo: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", f"{owner}__{repo}")
        return os.path.join(self.cache_dir, f"{safe}.json")

    def read(self, owner: str, repo: str) -> list[dict] | None:
        """Legacy inventory-only callers may only reuse complete entries."""
        entry = self.read_entry(owner, repo)
        if (entry and entry["tree_complete"] and not entry["unreadable_manifests"]
                and not entry["unresolved_projects"]):
            return entry["deps"]
        return None

    def read_entry(self, owner: str, repo: str) -> dict | None:
        try:
            with open(self.repo_path(owner, repo), encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
        if (not isinstance(data, dict) or data.get("schema") != CACHE_SCHEMA
                or not isinstance(data.get("tree_complete"), bool)
                or not all(isinstance(data.get(k), list)
                           for k in ("deps", "unreadable_manifests", "unresolved_projects"))):
            return None
        return data

    def write(self, owner: str, repo: str, deps: list[dict], *, sha: str | None = None,
              tree_complete: bool = True, unreadable_manifests=(), unresolved_projects=()) -> None:
        payload = {"schema": CACHE_SCHEMA, "sha": sha, "deps": deps,
                   "tree_complete": tree_complete, "unreadable_manifests": unreadable_manifests,
                   "unresolved_projects": unresolved_projects}
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.cache_dir,
                                         delete=False) as tmp:
            try:
                json.dump(payload, tmp)
                tmp.close()
                os.replace(tmp.name, self.repo_path(owner, repo))
            finally:
                if os.path.exists(tmp.name):
                    os.unlink(tmp.name)
