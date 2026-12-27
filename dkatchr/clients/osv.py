"""
OSVClient — HTTP wrapper + two-tier cache for OSV.dev.

MOVED FROM: dkatchr/osv_client.py (the HTTP+cache half).
WHY: The old osv_client.py mixed three concerns: HTTP wrapper, on-disk cache,
and the enrichment workflow (osv_enrich, osv_rows_for_repo, severity helpers).
The workflow now lives in core/osv_enrichment.py. This file is only the
network client + cache — same role as github.py for GitHub.

Two-tier cache:
  1. (ecosystem, package, version) → IDs and modified timestamps (default 24h)
  2. vuln_id → full record and fetch time (default maximum age 7 days)

On use, refresh details when any batch reports a newer revision or the record
ages out. Legacy records remain available as fallback until refresh succeeds.
"""

import json
import os
import re
import threading
import time
from datetime import datetime

import requests

from dkatchr.clients.ratelimit import TokenBucket
from dkatchr.clients.registry_cache import write_snapshot
from dkatchr.config import OSV_API_BASE, OSV_RECORD_CACHE_SCHEMA, OSV_RECORD_MAX_AGE
from dkatchr.logger import log

# Dependency and runtime scans can use separate clients before either saves
# the index. Keep revision hints local to the cache and its upstream.
_latest_by_cache: dict[tuple[str, str], dict[str, str]] = {}
_revision_lock = threading.Lock()


def _revision(value: str | None) -> tuple[datetime, str] | None:
    """Compare RFC 3339 instants, retaining protobuf's nanosecond precision."""
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", value)
    if not match:
        return None
    seconds, fraction, zone = match.groups()
    try:
        instant = datetime.fromisoformat(seconds + zone.replace("Z", "+00:00"))
    except ValueError:
        return None
    return instant, (fraction or "").ljust(9, "0")


class OSVClient:
    def __init__(
        self,
        cache_dir: str,
        ttl_seconds: int,
        rps: float,
        burst: float,
        api_base: str = OSV_API_BASE,
    ) -> None:
        self.api_base    = api_base
        self.cache_dir   = cache_dir
        self.index_path  = os.path.join(cache_dir, "index.json")
        self.vuln_dir    = os.path.join(cache_dir, "vulns")
        self.ttl         = int(ttl_seconds)
        self.limiter     = TokenBucket(rate=rps, capacity=burst)
        self.lock        = threading.Lock()
        os.makedirs(self.vuln_dir, exist_ok=True)
        self.index       = self._load_index()
        self._failed_refreshes: set[str] = set()
        with _revision_lock:
            key = (os.path.realpath(cache_dir), api_base)
            self._latest = _latest_by_cache.setdefault(key, {})
            # An expired tuple can still carry the newest revision of an ID.
            for entry in self.index.values():
                modified = entry.get("modified") if isinstance(entry, dict) else None
                if isinstance(modified, dict):
                    for vid, timestamp in modified.items():
                        self._remember(vid, timestamp)

    # ---- index ----------------------------------------------------------

    @staticmethod
    def _key(ecosystem: str, package: str, version: str) -> str:
        return f"{ecosystem}|{package}|{version}"

    def _load_index(self) -> dict:
        if not os.path.exists(self.index_path):
            return {}
        try:
            with open(self.index_path, encoding="utf-8") as f:
                index = json.load(f)
                return index if isinstance(index, dict) else {}
        except Exception:
            return {}

    def save_index(self) -> None:
        with self.lock:
            tmp = self.index_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.index, f, indent=2)
            os.replace(tmp, self.index_path)

    def get_cached_ids(self, ecosystem: str, package: str, version: str) -> list[str] | None:
        entry = self.index.get(self._key(ecosystem, package, version))
        if not isinstance(entry, dict):
            return None
        if time.time() - entry.get("queried_at", 0) > self.ttl:
            return None
        return list(entry.get("vuln_ids") or [])

    def _remember(self, vid: str, timestamp: str | None) -> None:
        previous = self._latest.get(vid)
        if not isinstance(timestamp, str) or timestamp == previous:
            return
        revision = _revision(timestamp)
        known = _revision(previous)
        if revision and (known is None or revision > known):
            self._latest[vid] = timestamp

    def set_cached_ids(self, ecosystem: str, package: str, version: str, ids: list[str]) -> None:
        with self.lock:
            self.index[self._key(ecosystem, package, version)] = {
                "vuln_ids":   ids,
                "modified":   {vid: self._latest[vid] for vid in ids if vid in self._latest},
                "queried_at": int(time.time()),
            }

    # ---- HTTP -----------------------------------------------------------

    def _post(self, path: str, body: dict, max_retries: int = 5) -> dict:
        url = f"{self.api_base}{path}"
        for attempt in range(max_retries):
            self.limiter.acquire()
            try:
                resp = requests.post(url, json=body, timeout=60)
            except requests.RequestException as e:
                wait = 2 ** attempt
                log(f"[!] OSV POST {path} network error: {e} — retrying in {wait}s")
                time.sleep(wait)
                continue
            if resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                wait = int(retry_after) if (retry_after and retry_after.isdigit()) else 2 ** attempt
                log(f"[!] OSV 429 — sleeping {wait}s")
                time.sleep(wait + 1)
                continue
            if resp.status_code >= 500:
                wait = 2 ** attempt
                log(f"[!] OSV {resp.status_code} — retrying in {wait}s")
                time.sleep(wait)
                continue
            if resp.status_code >= 400:
                log(f"[!] OSV POST {path} {resp.status_code}: {resp.text[:200]}")
                resp.raise_for_status()
            return resp.json()
        raise RuntimeError(f"OSV POST {path} failed after retries")

    def _get(self, path: str, max_retries: int = 5) -> dict | None:
        url = f"{self.api_base}{path}"
        for attempt in range(max_retries):
            self.limiter.acquire()
            try:
                resp = requests.get(url, timeout=30)
            except requests.RequestException:
                wait = 2 ** attempt
                time.sleep(wait)
                continue
            if resp.status_code == 404:
                return None
            if resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                wait = int(retry_after) if (retry_after and retry_after.isdigit()) else 2 ** attempt
                time.sleep(wait + 1)
                continue
            if resp.status_code >= 500:
                wait = 2 ** attempt
                time.sleep(wait)
                continue
            if resp.status_code >= 400:
                return None
            return resp.json()
        return None

    # ---- batch query ---------------------------------------------------

    def query_batch(self, tuples: list[tuple[str, str, str]]) -> list[list[str]]:
        """
        POST /v1/querybatch — returns list of vuln-ID lists in input order.
        Remember each match's modified timestamp even before set_cached_ids.
        """
        body = {
            "queries": [
                {"package": {"name": pkg, "ecosystem": eco}, "version": ver}
                for (eco, pkg, ver) in tuples
            ]
        }
        data = self._post("/querybatch", body)
        results = data.get("results") or []
        out: list[list[str]] = []
        with _revision_lock:
            for result in results:
                ids = []
                for vuln in result.get("vulns") or []:
                    vid = vuln.get("id") if isinstance(vuln, dict) else None
                    if isinstance(vid, str) and vid:
                        ids.append(vid)
                        self._remember(vid, vuln.get("modified"))
                out.append(ids)
        while len(out) < len(tuples):
            out.append([])
        return out

    # ---- vuln details --------------------------------------------------

    def _vuln_path(self, vuln_id: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", vuln_id)
        return os.path.join(self.vuln_dir, f"{safe}.json")

    def _read_record(self, path: str, vuln_id: str) -> tuple[dict | None, bool]:
        """Return the fallback record and whether it is fresh enough to use."""
        try:
            with open(path, encoding="utf-8") as f:
                entry = json.load(f)
        except (OSError, ValueError):
            return None, False
        if not isinstance(entry, dict):
            return None, False
        record = entry.get("record", entry)  # v1 was the raw advisory
        if not isinstance(record, dict) or record.get("id") != vuln_id:
            return None, False
        fetched = entry.get("fetched_at")
        if (entry.get("schema") != OSV_RECORD_CACHE_SCHEMA or not isinstance(fetched, int)
                or not 0 <= time.time() - fetched < OSV_RECORD_MAX_AGE):
            return record, False
        latest = _revision(self._latest.get(vuln_id))
        actual = _revision(record.get("modified"))
        return record, latest is None or (actual is not None and actual >= latest)

    def get_vuln(self, vuln_id: str) -> dict | None:
        path = self._vuln_path(vuln_id)
        cached, fresh = self._read_record(path, vuln_id)
        if fresh:
            return cached

        try:
            data = self._get(f"/vulns/{vuln_id}")
        except Exception:
            if cached is None:
                raise
            data = None
        # An incomplete or regressed response must not displace a usable copy.
        previous = _revision(cached.get("modified")) if cached else None
        incoming = _revision(data.get("modified")) if isinstance(data, dict) else None
        if (not isinstance(data, dict) or data.get("id") != vuln_id
                or (previous and (incoming is None or incoming < previous))):
            if cached is None:
                log(f"[!] OSV detail unavailable for {vuln_id}")
                return None
            with self.lock:
                if vuln_id not in self._failed_refreshes:
                    log(f"[!] OSV refresh failed for {vuln_id}, using cached advisory")
                    self._failed_refreshes.add(vuln_id)
            return cached

        with self.lock:
            self._failed_refreshes.discard(vuln_id)
        try:
            write_snapshot(path, {
                "schema": OSV_RECORD_CACHE_SCHEMA,
                "fetched_at": int(time.time()),
                "record": data,
            })
        except OSError:
            log(f"[!] OSV cache write failed for {vuln_id}")
        return data
