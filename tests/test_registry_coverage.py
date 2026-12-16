"""Offline registry replay through the clients and the two CLI scan passes."""

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock

import pytest
import requests
from urllib3.exceptions import ReadTimeoutError

from dkatchr.cli.run import _confusion_pass, _typosquat_pass
from dkatchr.clients import registry_meta, top_packages
from dkatchr.clients.registry_meta import RegistryMetaClient
from dkatchr.clients.top_packages import TopPackagesClient
from dkatchr.config import DKATCHR_USER_AGENT, NUGET_SERVICE_INDEX_URL
from dkatchr.core.confusion import detect_confusion
from dkatchr.core.typosquat import detect_typosquats
from dkatchr.parsers import manifest_handler

FIXTURES = Path(__file__).parent / "fixtures" / "registry_coverage"


def recorded(name):
    return json.loads((FIXTURES / (name + ".json")).read_text())


@pytest.fixture
def replay(monkeypatch):
    replies, calls, unexpected, acquisitions = [], [], [], []
    monkeypatch.setattr(registry_meta.TokenBucket, "acquire", lambda self: acquisitions.append(self))

    def send(_session, request, **kwargs):
        calls.append(request.url)
        if not replies:
            unexpected.append(request.url)
            raise AssertionError("unexpected request")
        assert request.headers["User-Agent"] == DKATCHR_USER_AGENT
        assert kwargs["timeout"] > 0
        value = replies.pop(0)
        if isinstance(value, Exception):
            raise value
        response = requests.Response()
        response.status_code = value if isinstance(value, int) else 200
        response.url = request.url
        response._content = (value if isinstance(value, str) else json.dumps(value)).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    yield replies, calls
    assert not unexpected
    assert replies == []
    assert len(acquisitions) == len(calls)


def nuget_responses(search):
    return [recorded(name) for name in ("nuget_index", "nuget_registration",
                                        "nuget_page_0", "nuget_page_1")] + [search]


def test_nuget_identity_pagination_and_cache(tmp_path, replay):
    replies, calls = replay
    search = recorded("nuget_search")
    search["data"][0]["owners"] = "ExampleOwner"
    replies.extend(nuget_responses(search))
    client = RegistryMetaClient(str(tmp_path))
    meta = client.get_package_meta("NuGet", "Example.Tools", "6.0.2")
    assert meta == {"exists": True, "latest_version": "8.0.1", "verified": True,
                    "owners": ["ExampleOwner"], "created_at": "2014-03-28T18:53:22.633+00:00",
                    "first_seen": "2022-06-14T17:17:14.433+00:00", "downloads": 323202720}
    assert calls[0] == NUGET_SERVICE_INDEX_URL
    assert "/registration5-gz-semver2/example.tools/index.json" in calls[1]
    assert parse_qs(urlsplit(calls[-1]).query)["q"] == ["packageid:example.tools"]
    assert RegistryMetaClient(str(tmp_path)).get_package_meta("NuGet", "EXAMPLE.TOOLS", "6.0.2.0") == meta
    replies.extend(nuget_responses(503)[1:])
    other = client.get_package_meta("NuGet", "Example.Tools", "0.1.0-alpha")
    assert other["first_seen"] == meta["created_at"]
    assert other["downloads"] is other["verified"] is None


def test_nuget_unlisted_inline_and_unrelated_search_hit(tmp_path, replay):
    replies, _ = replay
    page = recorded("nuget_page_0")
    page["items"][0]["catalogEntry"].update(listed=False, published="1900-01-01T00:00:00Z")
    search = recorded("nuget_search")
    search["data"][0]["id"] += ".Different"
    replies.extend([recorded("nuget_index"), {"items": [page]}, search])
    meta = RegistryMetaClient(str(tmp_path)).get_package_meta("NuGet", "Example.Tools", "0.1.0-alpha")
    assert meta["exists"] and meta["created_at"].startswith("2019-")
    assert meta["first_seen"] is meta["verified"] is meta["downloads"] is None


def test_nuget_404_ttl_and_transient_error(tmp_path, replay):
    replies, _ = replay
    client = RegistryMetaClient(str(tmp_path))
    replies.extend([recorded("nuget_index"), 500, 404])
    assert client.get_package_meta("NuGet", "Example.Missing") is None
    missing = client.get_package_meta("NuGet", "Example.Missing")
    assert missing["exists"] is False
    assert client.get_package_meta("NuGet", "Example.Missing") == missing
    replies.extend([recorded("nuget_index"), 429])
    assert RegistryMetaClient(str(tmp_path), ttl_seconds=0).get_package_meta("NuGet", "example.missing") is None


MAVEN_GROUP_URL = "https://repo1.maven.org/maven2/org/example/"
MAVEN_LIBRARY_URL = MAVEN_GROUP_URL + "library/maven-metadata.xml"


def maven_metadata():
    return (FIXTURES / "maven_metadata.xml").read_text()


def test_maven_version_timestamps_and_exact_scope(tmp_path, replay, monkeypatch):
    replies, calls = replay
    monkeypatch.setattr(registry_meta, "MAVEN_SEARCH_PAGE_SIZE", 1)
    pages = [recorded("maven_0"), recorded("maven_1")]
    replies.extend([maven_metadata(), *pages])
    docs = [page["response"]["docs"][0] for page in pages]
    newest, oldest = sorted(docs, key=lambda doc: doc["timestamp"], reverse=True)
    meta = RegistryMetaClient(str(tmp_path)).get_package_meta("Maven", "org.example:library", newest["v"])
    assert meta["exists"] and meta["group_exists"]
    assert meta["latest_version"] == "8.0.0" and meta["downloads"] is None
    for field, doc in [("created_at", oldest), ("first_seen", newest)]:
        assert datetime.fromisoformat(meta[field]).timestamp() == doc["timestamp"] / 1000
    assert calls[0] == MAVEN_LIBRARY_URL
    queries = [parse_qs(urlsplit(url).query) for url in calls[1:]]
    assert [q["start"] for q in queries] == [["0"], ["1"]]
    assert all(q["core"] == ["gav"] and q["q"] == ['g:"org.example" AND a:"library"'] for q in queries)


def test_maven_malformed_or_incomplete_is_unknown(tmp_path, replay):
    replies, _ = replay
    client = RegistryMetaClient(str(tmp_path))
    assert client.get_package_meta("Maven", 'group:" OR *') is None
    assert client.get_package_meta("Maven", "org..example:library") is None
    assert client.get_package_meta("Maven", "org.example:..") is None
    for broken in ("invalid XML", maven_metadata().replace("<artifactId>library", "<artifactId>other"), 503):
        replies.append(broken)
        assert client.get_package_meta("Maven", "org.example:library") is None


@pytest.mark.parametrize("directory", [503, '<pre><a href="../">../</a></pre>', "<html>Unavailable</html>"])
def test_maven_unconfirmed_group_is_unknown(tmp_path, replay, directory):
    replies, calls = replay
    replies.extend([404, directory])
    assert RegistryMetaClient(str(tmp_path)).get_package_meta("Maven", "org.example:library") is None
    assert calls == [MAVEN_LIBRARY_URL, MAVEN_GROUP_URL]


@pytest.mark.parametrize("failure", [503, requests.ReadTimeout(), {"response": {"numFound": 1, "docs": []}}])
def test_maven_solr_failure_preserves_artifact(tmp_path, replay, monkeypatch, failure):
    replies, calls = replay
    monkeypatch.setattr(registry_meta.time, "sleep", Mock())
    # Lose the second page after receiving a usable timestamp on the first.
    replies.extend([maven_metadata(), recorded("maven_0"), failure])
    if isinstance(failure, requests.Timeout):
        replies.append(failure)
    client = RegistryMetaClient(str(tmp_path))
    meta = client.get_package_meta("Maven", "org.example:library", "7.0.0")
    assert meta == {"exists": True, "group_exists": True, "latest_version": "8.0.0",
                    "created_at": None, "first_seen": None, "downloads": None}
    assert calls[0] == MAVEN_LIBRARY_URL


def test_maven_refreshes_solr_only_cache_and_reads_versions_list(tmp_path, replay):
    replies, calls = replay
    client = RegistryMetaClient(str(tmp_path))
    replies.extend([404, 404])
    assert client.get_package_meta("Maven", "org.example:library")["exists"] is False
    snapshot, = tmp_path.glob("*.json")
    old = json.loads(snapshot.read_text())
    old["schema"] = 2
    snapshot.write_text(json.dumps(old))

    xml = maven_metadata().replace("<latest>8.0.0</latest>", "").replace("<release>8.0.0</release>", "")
    replies.extend([xml, {"response": {"numFound": 0, "start": 0, "docs": []}}])
    meta = client.get_package_meta("Maven", "org.example:library")
    assert calls[2] == MAVEN_LIBRARY_URL
    assert meta["exists"] and meta["latest_version"] == "8.0.0"
    assert meta["created_at"] is meta["first_seen"] is None
    assert RegistryMetaClient(str(tmp_path)).get_package_meta("Maven", "org.example:library") == meta


@pytest.mark.parametrize("timeout", [
    requests.ReadTimeout(), requests.ConnectionError(ReadTimeoutError(None, None, "body timeout")),
])
def test_maven_timeout_retries_group_then_succeeds(tmp_path, replay, monkeypatch, timeout):
    replies, calls = replay
    sleep = Mock()
    monkeypatch.setattr(registry_meta.time, "sleep", sleep)
    replies.extend([404, timeout, (FIXTURES / "maven_directory.html").read_text()])
    meta = RegistryMetaClient(str(tmp_path)).get_package_meta("Maven", "org.example:library")
    assert meta["exists"] is False and meta["group_exists"] is True
    assert calls == [MAVEN_LIBRARY_URL, MAVEN_GROUP_URL, MAVEN_GROUP_URL]
    sleep.assert_called_once_with(registry_meta.MAVEN_TIMEOUT_BACKOFF)


def test_maven_confusion_counts_repository_timeouts_and_keeps_solr_failures(tmp_path, replay, monkeypatch):
    replies, calls = replay
    monkeypatch.setattr(registry_meta.time, "sleep", Mock())
    replies.extend([maven_metadata(), 503, requests.ReadTimeout(), requests.ReadTimeout()])
    client = RegistryMetaClient(str(tmp_path))
    inventory = {"fixture/project": [{"ecosystem": "Maven", "package": "org.example:" + artifact}
                                     for artifact in ("library", "unresolved")]}
    result = detect_confusion(inventory, [{"ecosystem": "Maven", "pattern": "org.example"}],
                              client.get_package_meta)
    assert result["stats"]["skipped_unresolved"] == 1
    finding, = result["findings"]
    assert finding["package"] == "org.example:library" and finding["severity"] == "HIGH"
    assert calls[-2:] == [MAVEN_GROUP_URL + "unresolved/maven-metadata.xml"] * 2


def test_go_version_observation_and_proxy_escaping(tmp_path, replay):
    replies, calls = replay
    row, info = recorded("go_index"), recorded("go_info")
    latest = {"Version": "v3.0.0", "Time": "2026-01-01T00:00:00Z"}
    unrelated = {**row, "Path": "another.example/Tools"}
    replies.extend(["v3.0.0\n", latest, info, "\n".join(map(json.dumps, [unrelated, row]))])
    meta = RegistryMetaClient(str(tmp_path)).get_package_meta("Go", row["Path"], row["Version"])
    assert meta == {"exists": True, "latest_version": "v3.0.0", "downloads": None,
                    "created_at": None, "first_seen": row["Timestamp"]}
    assert all("/vanity.example/!tools/" in url for url in calls[:3])
    assert calls[2].endswith(row["Version"] + ".info")
    assert parse_qs(urlsplit(calls[3]).query)["since"] == [info["Time"]]


def test_go_empty_tag_list_bounded_index_and_absence(tmp_path, replay, monkeypatch):
    replies, calls = replay
    info, row = recorded("go_info"), recorded("go_index")
    monkeypatch.setattr(registry_meta, "GO_INDEX_PAGE_SIZE", 1)
    monkeypatch.setattr(registry_meta, "GO_INDEX_MAX_PAGES", 2)
    replies.extend(["", info, json.dumps({**row, "Version": "other"}),
                   json.dumps({**row, "Path": "another.example/x"})])
    client = RegistryMetaClient(str(tmp_path))
    meta = client.get_package_meta("Go", row["Path"], info["Version"])
    assert meta["exists"] and meta["first_seen"] is None
    assert parse_qs(urlsplit(calls[-1]).query)["since"] == [row["Timestamp"]]
    replies.extend([404, 410, 503])
    assert client.get_package_meta("Go", "absent.example/x")["exists"] is False
    assert client.get_package_meta("Go", "absent.example/y") is None


def test_nuget_feed_quality_pagination_cache_and_stale(tmp_path, replay, monkeypatch):
    replies, calls = replay
    monkeypatch.setattr(top_packages, "NUGET_SEARCH_PAGE_SIZE", 2)
    replies.extend(recorded(f) for f in ("nuget_index", "nuget_rank_0", "nuget_rank_2"))
    client = TopPackagesClient(str(tmp_path), count=4)
    names, stats = client.get_top_with_stats("NuGet")
    assert names == ["Example.Library0", "Example.Library2", "Example.Library1", "Example.Library3"]
    assert stats == {"count": 4, "source": NUGET_SERVICE_INDEX_URL,
                     "fetched_at": stats["fetched_at"], "stale": False}
    assert isinstance(stats["fetched_at"], int)
    queries = [parse_qs(urlsplit(url).query) for url in calls[1:]]
    assert [q["skip"] for q in queries] == [["0"], ["2"]]
    assert all(q["sortBy"] == ["totalDownloads-desc"] and q["take"] == ["2"] for q in queries)
    smaller = TopPackagesClient(str(tmp_path), count=2)
    assert smaller.get_top("NuGet") == names[:2]
    replies.append(503)
    expired = TopPackagesClient(str(tmp_path), count=2, ttl_seconds=0)
    assert expired.get_top_with_stats("NuGet") == ([], {**stats, "count": 0, "stale": True})
    assert client.get_top_with_stats("Go") == ([], {"count": 0, "source": None,
                                                   "fetched_at": None, "stale": False})


@pytest.mark.parametrize("eco,package,responses", [
    ("npm", "example", [{"versions": {"1": {}, "2": {}}, "time": {"created": "A", "2": "B"}}, 503]),
    ("PyPI", "example", [{"releases": {"1": [{"upload_time_iso_8601": "A"}],
                                       "2": [{"upload_time_iso_8601": "B"}]}}]),
    ("crates.io", "example", [{"crate": {"created_at": "A"}, "versions": [{"num": "2", "created_at": "B"}]}]),
    ("RubyGems", "example", [{}, [{"number": "2", "created_at": "B"}, {"number": "1", "created_at": "A"}]]),
    ("Packagist", "example/tool", [{"packages": {"example/tool": [
        {"version": "2", "time": "B"}, {"version": "1", "time": "A"}]}}, 503]),
])
def test_existing_registry_first_seen(tmp_path, replay, eco, package, responses):
    replies, _ = replay
    replies.extend(responses)
    meta = RegistryMetaClient(str(tmp_path)).get_package_meta(eco, package, "2")
    assert (meta["created_at"], meta["first_seen"]) == ("A", "B")


def test_cli_confusion_from_manifests(tmp_path, replay):
    replies, calls = replay
    inventory = []
    for filename, manifest in [
        ("go.mod", "require vanity.example/Tools v1.0.0"),
        ("packages.config", '<packages><package id="Example.Tools" version="6.0.2"/></packages>'),
        ("pom.xml", "<project><dependencies><dependency><groupId>org.example</groupId>"
                    "<artifactId>private</artifactId><version>1</version></dependency></dependencies></project>"),
    ]:
        eco, parse = manifest_handler(filename)
        inventory.extend({**row, "file": filename, "ecosystem": eco} for row in parse(manifest))
    path = tmp_path / "patterns.json"
    path.write_text(json.dumps([{"ecosystem": eco, "pattern": pattern} for eco, pattern in
                                [("Go", "vanity.example/*"), ("Maven", "org.example"),
                                 ("NuGet", "EXAMPLE.*")]]))
    replies.extend(["", recorded("go_info"), 404, (FIXTURES / "maven_directory.html").read_text()])
    replies.extend(nuget_responses(recorded("nuget_search")))
    writer, totals = Mock(), {}
    _confusion_pass(SimpleNamespace(internal_patterns=str(path), cache_dir=str(tmp_path)),
                    {"fixture/project": inventory}, writer, totals)
    assert totals == {"confusion_hits": 3}
    rows = {r["ecosystem"]: r for r in writer.write_rows.call_args.args[0]}
    assert rows["Maven"]["severity"] == "MEDIUM" and rows["Go"]["severity"] == "HIGH"
    assert calls[2:4] == [MAVEN_GROUP_URL + "private/maven-metadata.xml", MAVEN_GROUP_URL]
    signals = json.loads(rows["Maven"]["suspicion_signals"])
    assert signals["group_exists"] and signals["artifact_exists"] is False
    assert signals["low_downloads"] is None
    assert json.loads(rows["NuGet"]["suspicion_signals"])["verified"] is True


def test_cli_typosquat_exact_id_and_verified_gate(tmp_path, replay):
    replies, _ = replay
    # One complete Gallery page, then the candidate's paged registration and
    # an exact search with low downloads and no reserved prefix.
    page = {"totalHits": 1, "data": [{"PackageRegistration": {"Id": "Example.Toolz", "DownloadCount": 5000}}]}
    search = recorded("nuget_search")
    search["data"][0].update(verified=False, totalDownloads=5)
    replies.extend([recorded("nuget_index"), page, *nuget_responses(search)])
    inv = {"fixture/project": [{"ecosystem": "NuGet", "package": p, "version": "1"}
                               for p in ["Example.Tools", "EXAMPLE.TOOLZ"]]}
    writer, totals = Mock(), {}
    _typosquat_pass(SimpleNamespace(cache_dir=str(tmp_path)), inv, writer, totals)
    assert totals == {"typosquat_hits": 1}
    row, = writer.write_rows.call_args.args[0]
    signals = json.loads(row["suspicion_signals"])
    assert signals["similar_to"] == "example.toolz" and signals["low_downloads"] is True
    assert signals["verified"] is False
    verified = {"exists": True, "verified": True, "downloads": 5, "owners": ["ExampleOwner"]}
    target = {"owners": ["exampleowner"]}

    def lookup(_eco, name):
        return target if name == "example.toolz" else verified

    result = detect_typosquats(inv, {"NuGet": ["Example.Toolz"]}, lookup)
    assert result["stats"]["checked"] == 1 and result["findings"] == []
    target["owners"] = ["SeparateOwner"]
    result = detect_typosquats(inv, {"NuGet": ["Example.Toolz"]}, lookup)
    assert result["findings"][0]["suspicion_signals"]["verified"] is True


def test_stale_npm_upstream_even_with_fresh_file(tmp_path, replay, monkeypatch):
    replies, _ = replay
    meta = {"dist-tags": {"latest": "1.0.0"}, "time": {"1.0.0": "2025-03-01T00:00:00Z"}}
    now = datetime(2025, 3, 1, tzinfo=timezone.utc).timestamp()
    monkeypatch.setattr(top_packages.time, "time", lambda: now)
    client = TopPackagesClient(str(tmp_path), max_age_days=1)
    replies.extend([meta, "export const topDownload = ['example']"])
    names, fresh = client.get_top_with_stats("npm")
    assert names == ["example"] and fresh["stale"] is False
    now += 2 * 86400
    replies.append(meta)
    assert client.get_top_with_stats("npm") == ([], {**fresh, "stale": True, "count": 0})


def test_cache_schema_and_growing_requested_rank_limit(tmp_path, replay):
    replies, _ = replay
    path = tmp_path / "NuGet.json"
    path.write_text(json.dumps({"schema": 1, "names": ["obsolete"], "fetched_at": 0}))
    replies.extend([recorded("nuget_index"), recorded("nuget_rank_0")])
    client = TopPackagesClient(str(tmp_path), count=2)
    assert client.get_top("NuGet") == ["Example.Library0", "Example.Library1"]
    # A healthy smaller snapshot cannot satisfy the larger limit. A failed
    # second page must not replace the complete smaller snapshot.
    larger = TopPackagesClient(str(tmp_path), count=4)
    replies.extend([recorded("nuget_index"), recorded("nuget_rank_0"), 503])
    names, stats = larger.get_top_with_stats("NuGet")
    assert not names and stats["count"] == 0 and stats["stale"] is False
    assert client.get_top("NuGet") == ["Example.Library0", "Example.Library1"]


def test_namespace_absence_and_unknown_version(tmp_path, replay):
    replies, _ = replay
    client = RegistryMetaClient(str(tmp_path))
    replies.extend([404, 404])
    meta = client.get_package_meta("Maven", "org.example:absent", "1")
    assert meta["exists"] is meta["group_exists"] is False
    replies.extend([maven_metadata(), recorded("maven_0"), recorded("maven_1")])
    meta = client.get_package_meta("Maven", "org.example:library", "unknown")
    assert meta["created_at"] and meta["first_seen"] is None


def test_supported_feed_failure_is_counted_separately():
    inventory = {"fixture/project": [{"ecosystem": eco, "package": "fixture-package"}
                                     for eco in ("Maven", "NuGet")]}
    result = detect_typosquats(inventory, {}, Mock(), supported_ecosystems=TopPackagesClient.SUPPORTED_ECOSYSTEMS)
    assert result["stats"]["skipped_unsupported"] == result["stats"]["skipped_no_feed"] == 1


@pytest.mark.parametrize(("eco", "response", "extra", "latest", "downloads"), [
    ("CocoaPods", {"versions": [{"name": "1.2", "created_at": "2020-01-02 00:00:00 UTC"}]}, [], None, None),
    ("Pub", {"name": "orbit", "latest": {"version": "1.2"}, "versions": [
        {"version": "1.2", "published": "2020-01-02T00:00:00Z"}]}, [{"downloadCount30Days": 4}], "1.2", 4),
    ("Hex", {"name": "orbit", "inserted_at": "2019-01-01", "latest_version": "1.2", "downloads": {"all": 9},
             "releases": [{"version": "1.2", "inserted_at": "2020-01-02"}]}, [], "1.2", 9),
    ("CRAN", {"Package": "orbit", "Version": "1.2", "_downloads": {"count": 8},
              "_releases": [{"version": "1.2", "date": "2020-01-02"}]}, [], "1.2", 8),
    ("Hackage", {"1.2": "normal", "1.10": "normal"}, [
        [{"packageName": "orbit", "downloads": 3}], "2020-01-02T00:00:00Z"], "1.10", 3),
    ("ConanCenter", 'versions:\n  "1.2":\n    folder: all', [], None, None),
    ("vcpkg", {"versions": [{"version-string": "2.0", "port-version": 2}]}, [], "2.0", None),
])
def test_package_index_metadata_and_cache(tmp_path, replay, eco, response, extra, latest, downloads):
    replies, calls = replay
    replies.extend([response, *extra])
    client = RegistryMetaClient(str(tmp_path))
    meta = client.get_package_meta(eco, "orbit", "1.2")
    assert meta["exists"] and meta["latest_version"] == latest and meta["downloads"] == downloads
    if eco not in ("vcpkg", "ConanCenter"):
        assert meta["first_seen"].startswith("2020-01-02")
    assert client.get_package_meta(eco, "orbit", "1.2") == meta
    assert len(calls) == 1 + len(extra)
    replies.extend([503, 404])
    assert client.get_package_meta(eco, "orbit-missing") is None
    assert client.get_package_meta(eco, "orbit-missing")["exists"] is False


@pytest.mark.parametrize(("eco", "pages"), [
    ("Pub", [{"packages": [{"package": "orbit"}], "next": "https://untrusted.invalid/"},
             {"packages": [{"package": "orbit"}, {"package": "orbit-leaf"}]}]),
    ("Hex", [[{"name": "orbit"}], [{"name": "orbit-leaf"}]]),
    ("CRAN", [{"results": [{"Package": "orbit"}], "total": 2},
              {"results": [{"Package": "orbit-leaf"}], "total": 2}]),
    ("Hackage", [[{"packageName": "orbit", "downloads": 3}, {"packageName": "orbit-leaf", "downloads": 2}]]),
])
def test_registry_rank_and_pagination(tmp_path, replay, eco, pages):
    replies, calls = replay
    replies.extend(pages)
    client = TopPackagesClient(str(tmp_path), count=2)
    names, stats = client.get_top_with_stats(eco)
    assert names == ["orbit", "orbit-leaf"] and stats["count"] == 2 and stats["source"]
    assert client.get_top(eco) == names
    assert len(calls) == len(pages) and all("untrusted.invalid" not in url for url in calls)
    if eco == "CRAN":
        assert calls[1].endswith("skip=1")
    elif eco in ("Pub", "Hex"):
        assert calls[1].endswith("page=2")


def test_registry_checks_skip_unsupported_and_unknown_sources(tmp_path, replay):
    metadata = RegistryMetaClient(str(tmp_path))
    ranking = TopPackagesClient(str(tmp_path))
    assert metadata.get_package_meta("SwiftURL", "git.example.invalid/example/orbit") is None
    assert metadata.get_package_meta("Pub", "../orbit") is None
    for eco in ("SwiftURL", "ConanCenter", "CocoaPods", "vcpkg"):
        assert ranking.get_top(eco) == []
    inv = {"fixture": [{"ecosystem": "SwiftURL", "package": "git.example.invalid/example/orbit", "origin": "git"},
                       {"ecosystem": "Pub", "package": "orbit", "origin": "unknown"},
                       {"ecosystem": "Pub", "package": "sdk", "origin": "sdk"}]}
    result = detect_confusion(inv, [], metadata.get_package_meta, supported_ecosystems=metadata.SUPPORTED_ECOSYSTEMS)
    assert result["stats"]["skipped_unsupported"] == 1 and not result["findings"]
    result = detect_typosquats({"fixture": [{"ecosystem": "CocoaPods", "package": "Orbit"}]}, {},
                               metadata.get_package_meta, supported_ecosystems=ranking.SUPPORTED_ECOSYSTEMS)
    assert result["stats"]["skipped_unsupported"] == 1 and not result["findings"]


def test_cli_hex_typosquat_metadata_gate(tmp_path, replay):
    replies, _ = replay
    replies.extend([[{"name": "orbit_leaf"}], [],
                    {"name": "orbit_leef", "latest_version": "1.2", "releases": [], "downloads": {"all": 2}}])
    writer, totals = Mock(), {}
    _typosquat_pass(SimpleNamespace(cache_dir=str(tmp_path)),
                    {"fixture": [{"ecosystem": "Hex", "package": "orbit_leef", "version": "1.2"}]}, writer, totals)
    assert totals == {"typosquat_hits": 1}
    row, = writer.write_rows.call_args.args[0]
    assert row["ecosystem"] == "Hex" and json.loads(row["suspicion_signals"])["similar_to"] == "orbit_leaf"
