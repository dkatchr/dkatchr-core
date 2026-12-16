"""
Registry metadata client — "does this package name exist on the PUBLIC
registry, and what does it look like there?"

WHY: The dependency-confusion pass needs one authoritative answer per
candidate name: exists / created when / latest version / download volume.
This is the single seam for all public-registry metadata lookups (one seam
per external system) — the detection logic in dkatchr/core/confusion.py is
pure and receives get_package_meta as an injected callable.

Behavior contract (mirrors KEV/EPSS fail-safe posture):
  - An unresolved existence lookup returns None and the caller skips that
    candidate. Optional metadata failures leave the affected fields unknown.
  - 404 is a VALID answer, cached as {"exists": False} — an unclaimed name is
    exactly what the caller needs to know.
  - The file cache at {cache_dir}/ is TTL'd (DEFAULT_REGISTRY_META_TTL,
    default 7 days), NOT permanent: a squat can appear tomorrow, and a 404
    cached as exists=false can become a claimed name.
  - Every request carries DKATCHR_USER_AGENT and goes through a per-registry
    TokenBucket. crates.io's policy is a HARD 1 req/s + mandatory identifying
    UA — respected via REGISTRY_META_RPS.

What this module does NOT do: no detection logic, no suspicion thresholds,
no DB access. It returns raw facts; core/confusion.py interprets them.
"""

import hashlib
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone
from html.parser import HTMLParser
from xml.etree import ElementTree

import requests
import yaml
from urllib3.exceptions import ReadTimeoutError

from dkatchr.clients.go_proxy import escape_go_path
from dkatchr.clients.nuget_service import NugetServiceIndex, normalize_version
from dkatchr.clients.registry_cache import read_snapshot, write_snapshot
from dkatchr.clients.ratelimit import TokenBucket
from dkatchr.config import (
    CRATESIO_META_URL,
    PACKAGE_INDEX_URLS,
    HACKAGE_RANK_URL,
    DEFAULT_REGISTRY_META_TTL,
    DKATCHR_USER_AGENT,
    GO_INDEX_MAX_PAGES,
    GO_INDEX_PAGE_SIZE,
    GO_INDEX_URL,
    GO_PROXY_INFO_URL,
    GO_PROXY_LATEST_URL,
    GO_PROXY_LIST_URL,
    MAVEN_META_CACHE_SCHEMA,
    MAVEN_REPOSITORY_URL,
    MAVEN_SEARCH_PAGE_SIZE,
    MAVEN_SEARCH_URL,
    MAVEN_TIMEOUT_BACKOFF,
    REGISTRY_META_CACHE_SCHEMA,
    NPM_DOWNLOADS_URL,
    NPM_REGISTRY_META_URL,
    PACKAGIST_DOWNLOADS_URL,
    PACKAGIST_META_URL,
    PYPI_META_URL,
    REGISTRY_META_RPS,
    REGISTRY_META_TIMEOUT,
    RUBYGEMS_META_URL,
    RUBYGEMS_VERSIONS_URL,
)
from dkatchr.logger import log


def _count(value):
    return value if type(value) is int and value >= 0 else None


def _not_found() -> dict:
    return {"exists": False, "created_at": None, "first_seen": None,
            "latest_version": None, "downloads": None}


def _pep503(name: str) -> str:
    """PEP 503 name normalization — PyPI treats Foo_Bar / foo.bar / foo-bar
    as the same project; lookups must use the normalized form."""
    return re.sub(r"[-_.]+", "-", name).lower()


class _MavenDirectory(HTMLParser):
    """Central's directory index links to children and the parent directory."""

    has_entries = False

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if re.fullmatch(r"[\w.-]+/?", href) and href.rstrip("/") not in (".", ".."):
                self.has_entries = True


class RegistryMetaClient:
    SUPPORTED_ECOSYSTEMS = frozenset(REGISTRY_META_RPS)

    def __init__(self, cache_dir: str,
                 ttl_seconds: int = DEFAULT_REGISTRY_META_TTL) -> None:
        self.cache_dir = cache_dir
        self.ttl = int(ttl_seconds)
        os.makedirs(cache_dir, exist_ok=True)
        self._buckets = {
            eco: TokenBucket(rate=rps, capacity=max(1.0, rps))
            for eco, rps in REGISTRY_META_RPS.items()
        }
        self._nuget = NugetServiceIndex()
        self._hackage_downloads = None
        self._session = requests.Session()
        self._session.headers["User-Agent"] = DKATCHR_USER_AGENT

    # ---- public API ---------------------------------------------------------

    def get_package_meta(self, ecosystem: str, name: str, version: str | None = None) -> dict | None:
        """Return package facts and, if requested, the exact version's first_seen.

        Unknown fields are None. A failed lookup returns None. A confirmed
        absence has exists=False, independently of Maven group ownership.
        """
        if (ecosystem not in self.SUPPORTED_ECOSYSTEMS or not isinstance(name, str)
                or not name or (version is not None and not isinstance(version, str))):
            return None
        if ecosystem == "PyPI":
            name = _pep503(name)
        elif ecosystem == "NuGet":
            name = name.lower()
            if version:
                version = normalize_version(version)
        key = json.dumps([ecosystem, name, version]).encode()
        path = os.path.join(self.cache_dir, hashlib.sha256(key).hexdigest() + ".json")
        schema = MAVEN_META_CACHE_SCHEMA if ecosystem == "Maven" else REGISTRY_META_CACHE_SCHEMA
        cached = read_snapshot(path, schema)
        if cached and 0 <= time.time() - cached["fetched_at"] < self.ttl:
            meta = cached.get("meta")
            if isinstance(meta, dict) and type(meta.get("exists")) is bool and "first_seen" in meta:
                return meta
        try:
            meta = self._fetch(ecosystem, name, version)
        except Exception as exc:
            log(f"[!] registry_meta: {ecosystem} lookup failed ({type(exc).__name__})")
            return None
        if meta is not None:
            try:
                write_snapshot(path, {"schema": schema,
                                      "fetched_at": int(time.time()), "meta": meta})
            except OSError:
                log(f"[!] registry_meta: {ecosystem} cache write failed")
        return meta

    # ---- fetch dispatch -----------------------------------------------------

    def _get(self, ecosystem: str, url: str) -> requests.Response:
        """Rate-limited GET. Raises on transport errors; the caller decides
        what each status code means (404 is a valid answer, not an error)."""
        self._buckets[ecosystem].acquire()
        return self._session.get(url, timeout=REGISTRY_META_TIMEOUT)

    def _fetch(self, ecosystem: str, name: str, version: str | None) -> dict | None:
        if ecosystem in PACKAGE_INDEX_URLS:
            return self._fetch_package_index(ecosystem, name, version)
        if ecosystem == "npm":
            return self._fetch_npm(name, version)
        if ecosystem == "PyPI":
            return self._fetch_pypi(name, version)
        if ecosystem == "crates.io":
            return self._fetch_crates(name, version)
        if ecosystem == "RubyGems":
            return self._fetch_rubygems(name, version)
        if ecosystem == "Packagist":
            return self._fetch_packagist(name, version)
        if ecosystem == "NuGet":
            return self._fetch_nuget(name, version)
        if ecosystem == "Maven":
            return self._fetch_maven(name, version)
        if ecosystem == "Go":
            return self._fetch_go(name, version)
        return None

    def _fetch_package_index(self, ecosystem: str, name: str, version: str | None) -> dict | None:
        # These registries address each package by a single URL path segment.
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", name):
            return None
        url = PACKAGE_INDEX_URLS[ecosystem].format(package=urllib.parse.quote(name, safe=""), initial=name[0])
        response = self._get(ecosystem, url)
        if response.status_code == 404:
            return _not_found()
        response.raise_for_status()
        meta = {**_not_found(), "exists": True}
        if ecosystem == "ConanCenter":
            versions = yaml.safe_load(response.text)["versions"]
            return meta if isinstance(versions, dict) and versions else None

        data = response.json()
        if ecosystem == "Hackage":
            return self._hackage_meta(data, url, name, version)
        if ecosystem == "vcpkg":
            latest = data["versions"][0]
            meta["latest_version"] = next(latest[k] for k in
                ("version", "version-semver", "version-date", "version-string") if isinstance(latest.get(k), str))
            return meta
        if ecosystem == "CocoaPods":
            dates = {r["name"]: r["created_at"].replace(" UTC", "+00:00") for r in data["versions"]}
            if not dates:
                return None
        elif ecosystem == "Hex" and data.get("name") == name:
            dates = {r["version"]: r["inserted_at"] for r in data["releases"] if r.get("inserted_at")}
            meta["created_at"] = data.get("inserted_at")
            meta["latest_version"] = data.get("latest_stable_version") or data.get("latest_version")
            meta["downloads"] = _count(data.get("downloads", {}).get("all"))
        elif ecosystem == "Pub" and data.get("name") == name:
            dates = {r["version"]: r["published"] for r in data["versions"] if r.get("published")}
            meta["latest_version"] = data["latest"]["version"]
            try:
                score = self._get(ecosystem, url + "/score")
                score.raise_for_status()
                meta["downloads"] = _count(score.json()["downloadCount30Days"])
            except (requests.RequestException, KeyError, TypeError, ValueError):
                pass
        elif ecosystem == "CRAN" and data.get("Package") == name:
            dates = {r["version"]: r["date"] for r in data.get("_releases", []) if r.get("date")}
            meta["latest_version"] = data["Version"]
            meta["downloads"] = _count(data.get("_downloads", {}).get("count"))
        else:
            return None
        meta["created_at"] = meta["created_at"] or min(dates.values(), default=None)
        meta["first_seen"] = dates.get(version)
        return meta

    def _hackage_meta(self, versions, url, name, version):
        if not isinstance(versions, dict) or not versions or not all(
                re.fullmatch(r"\d+(?:\.\d+)*", v) for v in versions):
            return None
        normal = [v for v, status in versions.items() if status == "normal"]
        latest = max(normal, key=lambda v: tuple(map(int, v.split("."))), default=None)
        meta = {**_not_found(), "exists": True, "latest_version": latest}
        try:
            if self._hackage_downloads is None:
                ranking = self._get("Hackage", HACKAGE_RANK_URL)
                ranking.raise_for_status()
                self._hackage_downloads = {r["packageName"]: r["downloads"] for r in ranking.json()}
            meta["downloads"] = _count(self._hackage_downloads.get(name))
        except (requests.RequestException, KeyError, TypeError, ValueError):
            pass
        if version in versions:
            try:
                stamp = self._get("Hackage", f"{url.removesuffix('.json')}-{version}/upload-time")
                stamp.raise_for_status()
                meta["first_seen"] = datetime.fromisoformat(stamp.text.strip().replace("Z", "+00:00")).isoformat()
            except (requests.RequestException, ValueError):
                pass
        return meta

    def _fetch_npm(self, name: str, version: str | None) -> dict | None:
        # Scoped names need the / encoded: @scope/pkg → @scope%2Fpkg.
        quoted = urllib.parse.quote(name, safe="@")
        resp = self._get("npm", NPM_REGISTRY_META_URL.format(package=quoted))
        if resp.status_code == 404:
            return _not_found()
        resp.raise_for_status()
        data = resp.json()
        downloads = None
        try:
            dl = self._get("npm", NPM_DOWNLOADS_URL.format(package=quoted))
            if dl.status_code == 200:
                downloads = dl.json().get("downloads")
        except Exception:
            log("[!] registry_meta: npm downloads unavailable — downloads unknown")
        return {
            "exists": True,
            "created_at": (data.get("time") or {}).get("created"),
            "first_seen": (data.get("time") or {}).get(version) if version in (data.get("versions") or {}) else None,
            "latest_version": (data.get("dist-tags") or {}).get("latest"),
            "downloads": downloads if isinstance(downloads, int) else None,
        }

    def _fetch_pypi(self, name: str, version: str | None) -> dict | None:
        resp = self._get("PyPI", PYPI_META_URL.format(package=name))
        if resp.status_code == 404:
            return _not_found()
        resp.raise_for_status()
        data = resp.json()
        # Project creation ≈ earliest upload across all releases. PyPI's JSON
        # download counts are deprecated (always -1) and pypistats is
        # deliberately NOT called — downloads stays None for PyPI (v1 limit).
        upload_times = [
            f.get("upload_time_iso_8601")
            for files in (data.get("releases") or {}).values()
            for f in (files or [])
            if isinstance(f, dict) and f.get("upload_time_iso_8601")
        ]
        return {
            "exists": True,
            "created_at": min(upload_times) if upload_times else None,
            "first_seen": min((f["upload_time_iso_8601"] for f in
                               (data.get("releases") or {}).get(version, [])
                               if f.get("upload_time_iso_8601")), default=None),
            "latest_version": (data.get("info") or {}).get("version"),
            "downloads": None,
        }

    def _fetch_crates(self, name: str, version: str | None) -> dict | None:
        resp = self._get("crates.io", CRATESIO_META_URL.format(package=name))
        if resp.status_code == 404:
            return _not_found()
        resp.raise_for_status()
        data = resp.json()
        crate = data.get("crate") or {}
        downloads = crate.get("downloads")
        return {
            "exists": True,
            "created_at": crate.get("created_at"),
            "first_seen": next((v.get("created_at") for v in data.get("versions", [])
                                if v.get("num") == version), None),
            "latest_version": crate.get("newest_version") or crate.get("max_version"),
            "downloads": downloads if isinstance(downloads, int) else None,
        }

    def _fetch_rubygems(self, name: str, version: str | None) -> dict | None:
        resp = self._get("RubyGems", RUBYGEMS_META_URL.format(package=name))
        if resp.status_code == 404:
            return _not_found()
        resp.raise_for_status()
        data = resp.json()
        # The gems endpoint has no gem-level creation date (version_created_at
        # is the LATEST version's date — wrong signal for an old gem with a
        # fresh release). Earliest version date comes from the versions
        # endpoint, best-effort.
        first_seen = created_at = None
        try:
            vresp = self._get("RubyGems", RUBYGEMS_VERSIONS_URL.format(package=name))
            if vresp.status_code == 200:
                versions = vresp.json()
                first_seen = min((v["created_at"] for v in versions if v.get("number") == version
                                  and v.get("created_at")), default=None)
                times = [v.get("created_at") for v in versions
                         if isinstance(v, dict) and v.get("created_at")]
                created_at = min(times) if times else None
        except Exception:
            log("[!] registry_meta: rubygems versions unavailable — created_at unknown")
        downloads = data.get("downloads")
        return {
            "exists": True,
            "created_at": created_at,
            "first_seen": first_seen,
            "latest_version": data.get("version"),
            "downloads": downloads if isinstance(downloads, int) else None,
        }

    def _fetch_packagist(self, name: str, version: str | None) -> dict | None:
        # Composer package names are always vendor/package — a name without a
        # slash cannot be claimed on Packagist at all.
        if "/" not in name:
            return _not_found()
        resp = self._get("Packagist", PACKAGIST_META_URL.format(package=name))
        if resp.status_code == 404:
            return _not_found()
        resp.raise_for_status()
        versions = ((resp.json().get("packages") or {}).get(name) or [])
        versions = [v for v in versions if isinstance(v, dict)]
        times = [v.get("time") for v in versions if v.get("time")]
        downloads = None
        try:
            dl = self._get("Packagist", PACKAGIST_DOWNLOADS_URL.format(package=name))
            if dl.status_code == 200:
                total = ((dl.json().get("package") or {}).get("downloads") or {}).get("total")
                downloads = total if isinstance(total, int) else None
        except Exception:
            log("[!] registry_meta: packagist downloads unavailable — downloads unknown")
        return {
            "exists": True,
            "created_at": min(times) if times else None,
            "first_seen": next((v.get("time") for v in versions
                                if version and version in (v.get("version"), v.get("version_normalized"))), None),
            # p2 lists versions newest-first.
            "latest_version": versions[0].get("version") if versions else None,
            "downloads": downloads,
        }

    def _fetch_nuget(self, name: str, version: str | None) -> dict | None:
        if not re.fullmatch(r"[a-z0-9_.-]+", name) or name in (".", ".."):
            return None

        def get(url):
            return self._get("NuGet", url)

        base = self._nuget.resource(get, "RegistrationsBaseUrl/3.6.0", "RegistrationsBaseUrl")
        response = get(f"{base.rstrip('/')}/{name}/index.json")
        if response.status_code == 404:
            return _not_found()
        response.raise_for_status()
        published = []
        first_seen = latest = None
        pages = response.json()["items"]
        if not isinstance(pages, list) or not pages:
            return None
        for page in pages:
            if "items" not in page:
                page_response = get(page["@id"])
                page_response.raise_for_status()
                page = page_response.json()
            if not isinstance(page["items"], list) or not page["items"]:
                return None
            for leaf in page["items"]:
                entry = leaf["catalogEntry"]
                if entry["id"].lower() != name:
                    raise ValueError("unexpected registration identity")
                release = entry["version"]
                stamp = entry.get("published")
                # NuGet uses 1900 as a sentinel for unlisted releases.
                if stamp and not stamp.startswith("1900-"):
                    published.append(stamp)
                    if version and normalize_version(release) == version:
                        first_seen = stamp
                if entry.get("listed", True):
                    latest = release  # registration pages run from lower to upper

        downloads = verified = owners = None
        try:
            search = self._nuget.resource(get, "SearchQueryService/3.5.0", "SearchQueryService")
            query = urllib.parse.urlencode({"q": f"packageid:{name}", "prerelease": "true",
                                           "semVerLevel": "2.0.0"})
            response = get(f"{search}?{query}")
            response.raise_for_status()
            for row in response.json()["data"]:
                if row["id"].lower() == name:
                    value = row.get("totalDownloads")
                    downloads = value if type(value) is int and value >= 0 else None
                    flag = row.get("verified")
                    verified = flag if isinstance(flag, bool) else None
                    owners = row.get("owners")
                    if isinstance(owners, str):
                        owners = [owners]
                    if not isinstance(owners, list) or not all(isinstance(o, str) and o for o in owners):
                        owners = None
                    latest = row.get("version") or latest
                    break
        except (requests.RequestException, KeyError, TypeError, ValueError):
            log("[!] registry_meta: NuGet search metadata unavailable")
        return {"exists": True, "created_at": min(published, default=None),
                "first_seen": first_seen, "latest_version": latest,
                "downloads": downloads, "verified": verified, "owners": owners}

    def _maven_get(self, url: str) -> requests.Response:
        try:
            return self._get("Maven", url)
        except requests.Timeout:
            pass
        except requests.ConnectionError as exc:
            # Requests wraps a read timeout during body download in ConnectionError.
            if not exc.args or not isinstance(exc.args[0], ReadTimeoutError):
                raise
        time.sleep(MAVEN_TIMEOUT_BACKOFF)
        return self._get("Maven", url)

    def _maven_dates(self, group: str, artifact: str, version: str | None) -> tuple[str | None, str | None]:
        query = f'g:"{group}" AND a:"{artifact}"'
        start = 0
        releases = {}
        while True:
            params = urllib.parse.urlencode({"q": query, "rows": MAVEN_SEARCH_PAGE_SIZE,
                                             "wt": "json", "core": "gav", "start": start})
            response = self._maven_get(f"{MAVEN_SEARCH_URL}?{params}")
            response.raise_for_status()
            page = response.json()["response"]
            total, docs = page["numFound"], page["docs"]
            if (type(total) is not int or total < start or page["start"] != start
                    or not isinstance(docs, list) or (not docs and total != 0)
                    or start + len(docs) > total):
                raise ValueError("inconsistent Maven search page")
            for doc in docs:
                if (doc["g"], doc["a"]) != (group, artifact) or doc["v"] in releases:
                    raise ValueError("unexpected Maven coordinate")
                releases[doc["v"]] = doc.get("timestamp")
            start += len(docs)
            if start == total:
                break

        dated = {v: datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat()
                 for v, ms in releases.items() if type(ms) is int and ms > 0}
        return min(dated.values(), default=None), dated.get(version)

    def _fetch_maven(self, name: str, version: str | None) -> dict | None:
        group, sep, artifact = name.partition(":")
        if (not sep or not all(re.fullmatch(r"[\w-]+", part) for part in group.split("."))
                or not re.fullmatch(r"[\w.-]+", artifact) or artifact in (".", "..")):
            return None
        group_url = f"{MAVEN_REPOSITORY_URL}/{group.replace('.', '/')}/"
        response = self._maven_get(f"{group_url}{artifact}/maven-metadata.xml")
        if response.status_code == 404:
            directory = self._maven_get(group_url)
            if directory.status_code == 404:
                return {**_not_found(), "group_exists": False}
            if directory.status_code == 200:
                listing = _MavenDirectory()
                listing.feed(directory.text)
                listing.close()
                if listing.has_entries:
                    return {**_not_found(), "group_exists": True}
            return None
        if response.status_code != 200:
            return None
        root = ElementTree.fromstring(response.content)
        if (root.findtext("{*}groupId") != group or root.findtext("{*}artifactId") != artifact
                or root.tag.split("}")[-1] != "metadata"):
            return None
        versioning = root.find("{*}versioning")
        latest = None
        if versioning is not None:
            latest = (versioning.findtext("{*}latest") or versioning.findtext("{*}release")
                      or versioning.findtext("{*}versions/{*}version[last()]"))
        try:
            created_at, first_seen = self._maven_dates(group, artifact, version)
        except Exception as exc:
            # An enrichment failure must preserve the repository's existence evidence.
            log(f"[!] registry_meta: Maven release timestamps unavailable ({type(exc).__name__})")
            created_at = first_seen = None
        return {"exists": True, "group_exists": True, "created_at": created_at,
                "first_seen": first_seen, "latest_version": latest, "downloads": None}

    def _fetch_go(self, name: str, version: str | None) -> dict | None:
        if (not all(re.fullmatch(r"[A-Za-z0-9._~-]+", part) and part not in (".", "..")
                    for part in name.split("/")) or "." not in name.split("/")[0]):
            return None
        module = escape_go_path(name)
        listing = self._get("Go", GO_PROXY_LIST_URL.format(module=module))
        if listing.status_code not in (404, 410):
            listing.raise_for_status()
        # A pseudo-version-only module may have an empty tag list.
        latest = self._get("Go", GO_PROXY_LATEST_URL.format(module=module))
        if latest.status_code in (404, 410):
            if listing.ok and listing.text.strip():
                return None  # inconsistent answers
            return _not_found()
        latest.raise_for_status()
        info = latest.json()
        latest_version = info["Version"]
        if not isinstance(latest_version, str) or not latest_version:
            return None
        first_seen = None
        if version and re.fullmatch(r"v[0-9][0-9A-Za-z.+-]*", version):
            try:
                if version != latest_version:
                    exact = self._get("Go", GO_PROXY_INFO_URL.format(
                        module=module, version=escape_go_path(version)))
                    exact.raise_for_status()
                    info = exact.json()
                if info["Version"] == version and info.get("Time"):
                    first_seen = self._go_index_time(name, version, info["Time"])
            except (requests.RequestException, ValueError, KeyError, TypeError):
                log("[!] registry_meta: Go version observation unavailable")
        return {"exists": True, "created_at": None, "first_seen": first_seen,
                "latest_version": latest_version, "downloads": None}

    def _go_index_time(self, module: str, version: str, since: str) -> str | None:
        # The index has a time cursor and no module filter. Start near the
        # upstream commit time and only accept an exact observed path/version.
        for _ in range(GO_INDEX_MAX_PAGES):
            query = urllib.parse.urlencode({"since": since, "limit": GO_INDEX_PAGE_SIZE})
            response = self._get("Go", GO_INDEX_URL + "?" + query)
            response.raise_for_status()
            rows = [json.loads(line) for line in response.text.splitlines() if line]
            for row in rows:
                if row["Path"] == module and row["Version"] == version:
                    return row["Timestamp"]
            if len(rows) < GO_INDEX_PAGE_SIZE or rows[-1]["Timestamp"] == since:
                break
            since = rows[-1]["Timestamp"]
        return None
