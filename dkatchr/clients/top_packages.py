"""
Top-packages feed client — "what are the most-downloaded public packages on
this ecosystem's registry?"

WHY: The typosquatting pass needs a ranked set of popular package names per
ecosystem to measure edit-distance against — an attacker registers "reqeusts"
hoping someone typos the top package "requests". This is the single seam for
all top-package-ranking feeds (one seam per external system); the detection
logic in dkatchr/core/typosquat.py is pure and receives the fetched sets plus
an injected registry-metadata lookup (RegistryMetaClient, reused — the typosquat
pass adds NO second registry client).

Ranking sources:
  - NuGet: Gallery search from the v3 service index, ordered by total downloads.
  - PyPI: hugovk/top-pypi-packages, ~15k names, already download-ranked.
  - crates.io: official API, download-sorted, paginated — goes through the HARD
    1 req/s TokenBucket + DKATCHR_USER_AGENT (same policy as registry_meta).
  - Packagist: popular-packages explorer, paginated.
  - RubyGems: the official "most downloaded" endpoint — ONLY ~top 50 (near-zero
    coverage; documented, included for completeness).
  - npm: NO official ranking feed. Community-maintained npm-high-impact list,
    freshness-gated (rejected if older than TOP_PACKAGES_MAX_AGE_DAYS).

Behavior contract (mirrors KEV/EPSS/registry_meta fail-safe posture):
  - get_top() NEVER raises. Any fetch failure → empty list (log + that
    ecosystem's typosquat check is skipped). One feed failure never kills a scan.
  - The file cache at {cache_dir}/ is TTL'd (DEFAULT_TOP_PACKAGES_TTL, default
    7 days), NOT permanent: the top-N set shifts over time.
  - Every feed request uses its registry token bucket.

What this module does NOT do: no detection logic, no edit-distance, no DB
access, NO vendored/committed name lists (the "no static data maps" rule — the
lists are always fetched + cached). It returns raw ranked names; the core
normalizes and interprets them.
"""

import math
import os
import re
import time
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urlencode

import requests

from dkatchr.clients.nuget_service import NugetServiceIndex
from dkatchr.clients.registry_cache import read_snapshot, write_snapshot
from dkatchr.clients.ratelimit import TokenBucket
from dkatchr.config import (
    DEFAULT_TOP_PACKAGES_TTL,
    DKATCHR_USER_AGENT,
    PUB_RANK_URL, HEX_RANK_URL, HACKAGE_RANK_URL, CRAN_RANK_URL,
    REGISTRY_META_RPS,
    NUGET_SEARCH_PAGE_SIZE,
    TOP_PACKAGES_CACHE_SCHEMA,
    TOP_PACKAGES_SOURCES,
    TOP_PACKAGES_COUNT,
    TOP_PACKAGES_CRATES_URL,
    TOP_PACKAGES_MAX_AGE_DAYS,
    TOP_PACKAGES_NPM_DATA_URL,
    TOP_PACKAGES_NPM_REGISTRY_URL,
    TOP_PACKAGES_PACKAGIST_URL,
    TOP_PACKAGES_PYPI_URL,
    TOP_PACKAGES_RUBYGEMS_URL,
    TOP_PACKAGES_TIMEOUT,
)
from dkatchr.logger import log

# Callback signature: progress({"phase": "top_packages_fetch", "ecosystem",
# "fetched"}). Emit failures are swallowed — progress must never break the work.
ProgressCb = Callable[[dict], None] | None

# npm-high-impact's data file is `export const topDownload = ['a', 'b', ...]`.
# npm package names never contain a single quote, so every quoted token is a name.
_NPM_NAME_RE = re.compile(r"'([^']+)'")


class TopPackagesClient:
    SUPPORTED_ECOSYSTEMS = frozenset(TOP_PACKAGES_SOURCES)

    def __init__(self, cache_dir: str,
                 ttl_seconds: int = DEFAULT_TOP_PACKAGES_TTL,
                 count: int = TOP_PACKAGES_COUNT,
                 max_age_days: int = TOP_PACKAGES_MAX_AGE_DAYS) -> None:
        self.cache_dir = cache_dir
        self.ttl = int(ttl_seconds)
        self.count = int(count)
        self.max_age_days = int(max_age_days)
        os.makedirs(cache_dir, exist_ok=True)
        # Per-registry TokenBucket for the paginated feeds. crates.io's policy is
        # a HARD 1 req/s (REGISTRY_META_RPS) — reused so the whole codebase shares
        # one crates.io rate policy.
        self._buckets = {
            eco: TokenBucket(rate=rps, capacity=max(1.0, rps))
            for eco, rps in REGISTRY_META_RPS.items()
        }
        self._session = requests.Session()
        self._session.headers["User-Agent"] = DKATCHR_USER_AGENT
        self._nuget = NugetServiceIndex()

    # ---- public API ---------------------------------------------------------

    def get_top(self, ecosystem: str, on_progress: ProgressCb = None) -> list[str]:
        """Return the ranked names. Existing detection callers consume this list."""
        names, _ = self.get_top_with_stats(ecosystem, on_progress)
        return names

    def get_top_with_stats(self, ecosystem: str, on_progress: ProgressCb = None) -> tuple[list[str], dict]:
        """Return usable names and their coverage. fetched_at is Unix time (UTC)."""
        source = TOP_PACKAGES_SOURCES.get(ecosystem)
        stats = {"count": 0, "source": source, "fetched_at": None, "stale": False}
        if not source or self.count <= 0:
            return [], stats
        path = os.path.join(self.cache_dir, ecosystem + ".json")
        cached = read_snapshot(path, TOP_PACKAGES_CACHE_SCHEMA)
        if (cached and isinstance(cached.get("names"), list)
                and all(isinstance(n, str) and n for n in cached["names"])
                and type(cached.get("limit")) is int):
            stamp = cached["fetched_at"]
            expired = not 0 <= time.time() - stamp < self.ttl
            if ecosystem == "npm":
                expired |= self._npm_stale(cached.get("published"))
            stats.update(fetched_at=stamp, stale=expired)
            if not expired and cached["limit"] >= self.count:
                names = cached["names"][:self.count]
                return names, {**stats, "count": len(names)}

        published = None
        try:
            if ecosystem == "npm":
                names, published = self._fetch_npm(on_progress)
            else:
                names = self._fetch(ecosystem, on_progress)
        except Exception as exc:
            log(f"[!] top_packages: {ecosystem} feed failed ({type(exc).__name__})")
            return [], stats
        if not names or not all(isinstance(n, str) and n for n in names):
            if ecosystem == "npm" and published is not None and self._npm_stale(published):
                stats["stale"] = True
            return [], stats
        stamp = int(time.time())
        snapshot = {"schema": TOP_PACKAGES_CACHE_SCHEMA, "limit": self.count,
                    "names": names, "fetched_at": stamp}
        if ecosystem == "npm":
            snapshot["published"] = published
        try:
            write_snapshot(path, snapshot)
        except OSError:
            log(f"[!] top_packages: {ecosystem} cache write failed")
        return names, {**stats, "count": len(names), "fetched_at": stamp, "stale": False}

    # ---- fetch dispatch -----------------------------------------------------

    def _emit(self, on_progress: ProgressCb, ecosystem: str, fetched: int) -> None:
        if not on_progress:
            return
        try:
            on_progress({"phase": "top_packages_fetch",
                         "ecosystem": ecosystem, "fetched": fetched})
        except Exception:
            pass  # progress emit failures must never break the work

    def _fetch(self, ecosystem: str, on_progress: ProgressCb) -> list[str]:
        if ecosystem in ("Pub", "Hex", "CRAN"):
            return self._fetch_ranked_pages(ecosystem, on_progress)
        if ecosystem == "Hackage":
            response = self._get(HACKAGE_RANK_URL, ecosystem)
            response.raise_for_status()
            names = [r["packageName"] for r in response.json()][:self.count]
            self._emit(on_progress, ecosystem, len(names))
            return names
        if ecosystem == "NuGet":
            return self._fetch_nuget(on_progress)
        if ecosystem == "PyPI":
            return self._fetch_pypi(on_progress)
        if ecosystem == "crates.io":
            return self._fetch_crates(on_progress)
        if ecosystem == "Packagist":
            return self._fetch_packagist(on_progress)
        if ecosystem == "RubyGems":
            return self._fetch_rubygems(on_progress)
        return []

    def _fetch_ranked_pages(self, ecosystem, on_progress):
        names = {}
        page = 1
        offset = 0
        while len(names) < self.count:
            if ecosystem == "CRAN":
                url = CRAN_RANK_URL.format(limit=min(100, self.count - len(names)), skip=offset)
            else:
                template = PUB_RANK_URL if ecosystem == "Pub" else HEX_RANK_URL
                url = template.format(page=page)
            response = self._get(url, ecosystem)
            response.raise_for_status()
            data = response.json()
            if ecosystem == "Pub":
                items = [r["package"] for r in data["packages"]]
            elif ecosystem == "Hex":
                items = [r["name"] for r in data]
            else:
                items = [r["Package"] for r in data["results"]]
                offset += len(items)
            if not items:
                break
            before = len(names)
            names.update(dict.fromkeys(items))
            if len(names) == before:
                break
            self._emit(on_progress, ecosystem, min(len(names), self.count))
            if ecosystem == "Pub" and not data.get("next"):
                break
            if ecosystem == "CRAN" and offset >= data["total"]:
                break
            page += 1
        return list(names)[:self.count]

    def _get(self, url: str, ecosystem: str) -> requests.Response:
        self._buckets[ecosystem].acquire()
        return self._session.get(url, timeout=TOP_PACKAGES_TIMEOUT)

    def _fetch_pypi(self, on_progress: ProgressCb) -> list[str]:
        resp = self._get(TOP_PACKAGES_PYPI_URL, "PyPI")
        resp.raise_for_status()
        rows = resp.json().get("rows") or []
        names = [r["project"] for r in rows
                 if isinstance(r, dict) and r.get("project")][: self.count]
        self._emit(on_progress, "PyPI", len(names))
        log(f"[+] top_packages: fetched {len(names)} PyPI names")
        return names

    def _fetch_crates(self, on_progress: ProgressCb) -> list[str]:
        names: list[str] = []
        pages = math.ceil(self.count / 100)
        for page in range(1, pages + 1):
            resp = self._get(TOP_PACKAGES_CRATES_URL.format(page=page), ecosystem="crates.io")
            resp.raise_for_status()
            crates = resp.json().get("crates") or []
            if not crates:
                break
            names.extend(c["name"] for c in crates
                         if isinstance(c, dict) and c.get("name"))
            self._emit(on_progress, "crates.io", len(names))
            if len(names) >= self.count:
                break
        names = names[: self.count]
        log(f"[+] top_packages: fetched {len(names)} crates.io names")
        return names

    def _fetch_packagist(self, on_progress: ProgressCb) -> list[str]:
        names: list[str] = []
        pages = math.ceil(self.count / 100)
        for page in range(1, pages + 1):
            resp = self._get(TOP_PACKAGES_PACKAGIST_URL.format(page=page), ecosystem="Packagist")
            resp.raise_for_status()
            packages = resp.json().get("packages") or []
            if not packages:
                break
            names.extend(p["name"] for p in packages
                         if isinstance(p, dict) and p.get("name"))
            self._emit(on_progress, "Packagist", len(names))
            if len(names) >= self.count:
                break
        names = names[: self.count]
        log(f"[+] top_packages: fetched {len(names)} Packagist names")
        return names

    def _fetch_rubygems(self, on_progress: ProgressCb) -> list[str]:
        # The "most downloaded" endpoint returns ~top 50 as [[gem_dict, count], …].
        # RubyGems omits a bare `name` here, so derive it from full_name + number
        # ("nokogiri-1.16.0-x86_64-linux" split on "-1.16.0" → "nokogiri").
        resp = self._get(TOP_PACKAGES_RUBYGEMS_URL, "RubyGems")
        resp.raise_for_status()
        gems = resp.json().get("gems") or []
        names: list[str] = []
        for entry in gems:
            gem = entry[0] if isinstance(entry, (list, tuple)) and entry else entry
            if not isinstance(gem, dict):
                continue
            full = gem.get("full_name") or ""
            num = gem.get("number") or ""
            name = full.split(f"-{num}")[0] if (num and f"-{num}" in full) else (gem.get("name") or full)
            if name:
                names.append(name)
        names = names[: self.count]
        self._emit(on_progress, "RubyGems", len(names))
        log(f"[+] top_packages: fetched {len(names)} RubyGems names (near-zero coverage by design)")
        return names

    def _fetch_npm(self, on_progress: ProgressCb) -> tuple[list[str], float | None]:
        # No official ranking feed — use npm-high-impact's published download
        # list, but only if it's fresh (freshness-gated per the spec).
        response = self._get(TOP_PACKAGES_NPM_REGISTRY_URL, "npm")
        response.raise_for_status()
        meta = response.json()
        latest = (meta.get("dist-tags") or {}).get("latest")
        if not latest:
            log("[!] top_packages: npm-high-impact has no latest version — npm skipped")
            return [], None
        times = meta.get("time") or {}
        published = self._parse_iso(times.get(latest) or times.get("modified"))
        stamp = published.timestamp() if published else None
        if self._npm_stale(stamp):
            log("[!] top_packages: npm ranking is outside the freshness window")
            return [], stamp
        resp = self._get(TOP_PACKAGES_NPM_DATA_URL.format(version=latest), "npm")
        resp.raise_for_status()
        names = _NPM_NAME_RE.findall(resp.text)[: self.count]
        self._emit(on_progress, "npm", len(names))
        log(f"[+] top_packages: fetched {len(names)} npm names (npm-high-impact@{latest})")
        return names, stamp

    @staticmethod
    def _parse_iso(ts: str | None) -> datetime | None:
        if not ts or not isinstance(ts, str):
            return None
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

    def _npm_stale(self, published) -> bool:
        return (not isinstance(published, (int, float))
                or time.time() - published > self.max_age_days * 86400)

    def _fetch_nuget(self, on_progress: ProgressCb) -> list[str]:
        def get(url):
            return self._get(url, "NuGet")

        # Ordinary SearchQueryService ignores sortBy. The Gallery search
        # resource in the same v3 index implements totalDownloads-desc.
        base = self._nuget.resource(get, "SearchGalleryQueryService/3.0.0-rc")
        downloads_by_id = {}
        skip = 0
        while len(downloads_by_id) < self.count:
            take = min(NUGET_SEARCH_PAGE_SIZE, self.count - len(downloads_by_id))
            query = urlencode({"sortBy": "totalDownloads-desc", "skip": skip,
                               "take": take, "semVerLevel": "2.0.0", "prerelease": "true"})
            response = get(f"{base.rstrip('/')}/search/query?{query}")
            response.raise_for_status()
            page = response.json()
            previous_count = len(downloads_by_id)
            for row in page["data"]:
                registration = row["PackageRegistration"]
                name, downloads = registration["Id"], registration["DownloadCount"]
                if not isinstance(name, str) or not name or type(downloads) is not int or downloads < 0:
                    raise ValueError("invalid NuGet download ranking")
                downloads_by_id[name.lower()] = (name, downloads)
            self._emit(on_progress, "NuGet", len(downloads_by_id))
            skip += len(page["data"])
            if skip >= page["totalHits"]:
                break
            if len(downloads_by_id) == previous_count:
                raise ValueError("incomplete NuGet download ranking")
        # Downloads can change between page requests. Preserve a unique,
        # descending ranking for the snapshot returned to this scan.
        ranked = sorted(downloads_by_id.values(), key=lambda item: item[1], reverse=True)
        return [name for name, _ in ranked[:self.count]]
