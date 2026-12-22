"""Offline NVD replay for raw CVE requests, runtime applicability and caching."""

import json
import time

import pytest

from dkatchr.clients import nvd as nvd_mod
from dkatchr.clients.nvd import NVDClient
from dkatchr.core.runtime_versions import nvd_runtime_match


class _Resp:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload or {}
        self.text = json.dumps(self._payload)
        self.headers = {}

    def json(self):
        return self._payload


def _client(tmp_path, monkeypatch, responses, calls, api_key="k-123"):
    def fake_get(url, params=None, headers=None, timeout=None):
        calls.append({"params": dict(params or {}), "headers": dict(headers or {})})
        return responses.pop(0)
    monkeypatch.setattr(nvd_mod.requests, "get", fake_get)
    c = NVDClient(cache_dir=str(tmp_path), api_key=api_key)
    c.limiter.acquire = lambda *a, **k: None
    return c


def test_api_key_sent_as_header_not_query_param(tmp_path, monkeypatch):
    calls = []
    rec = {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2021-44228"}}]}
    c = _client(tmp_path, monkeypatch, [_Resp(200, rec)], calls)
    assert c.get_cve("CVE-2021-44228") == rec
    assert calls[0]["headers"] == {"apiKey": "k-123"}
    assert "apiKey" not in calls[0]["params"]


def test_no_key_sends_no_header(tmp_path, monkeypatch):
    calls = []
    c = _client(tmp_path, monkeypatch, [_Resp(200, {"totalResults": 0, "vulnerabilities": []})],
                calls, api_key=None)
    c.get_cve("CVE-2099-0001")
    assert calls[0]["headers"] == {}


def test_404_is_not_cached(tmp_path, monkeypatch):
    calls = []
    rec = {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2020-1"}}]}
    c = _client(tmp_path, monkeypatch, [_Resp(404), _Resp(200, rec)], calls)
    assert c.get_cve("CVE-2020-1") is None
    assert c.get_cve("CVE-2020-1") == rec          # retried, not a cached "not found"
    assert len(calls) == 2


def test_legacy_not_found_sentinel_is_refetched(tmp_path, monkeypatch):
    calls = []
    rec = {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2020-2"}}]}
    c = _client(tmp_path, monkeypatch, [_Resp(200, rec)], calls)
    with open(c._cve_path("CVE-2020-2"), "w") as fh:
        json.dump({"not_found": True}, fh)
    assert c.get_cve("CVE-2020-2") == rec
    assert c.get_cve("CVE-2020-2") == rec          # now a real cache hit
    assert len(calls) == 1


def _criterion(version="*", update="*", product="example:engine", vulnerable=True, **bounds):
    return {"criteria": f"cpe:2.3:a:{product}:{version}:{update}:*:*:*:*:*:*",
            "vulnerable": vulnerable, **bounds}


def _node(*matches, operator="OR", negate=False):
    return {"operator": operator, "negate": negate, "cpeMatch": list(matches)}


def _record(number, *configs):
    cve = {"id": f"CVE-2099-{number:04}", "descriptions": [{"lang": "en", "value": "Example issue"}]}
    if configs:
        cve["configurations"] = list(configs)
    return {"cve": cve}


def _page(*records, total=None):
    return _Resp(200, {"resultsPerPage": len(records), "totalResults": total or len(records),
                       "vulnerabilities": list(records)})


def test_product_filters_across_pages_and_caches_only_verified_fixes(tmp_path, monkeypatch, caplog):
    first = _page(
        _record(1, {"nodes": [_node(_criterion("1.0.0"))]}),
        _record(2, {"nodes": [_node(_criterion(), _criterion(product="example:other"))]}),
        _record(3), total=5)
    second = _page(
        _record(4, {"nodes": [_node(
            _criterion(versionEndExcluding="2.9.2"),
            _criterion(versionStartIncluding="2.10.0", versionEndExcluding="2.11.0"),
            _criterion(versionStartIncluding="3.0.0", versionEndExcluding="3.1.0"),
            _criterion(product="example:engine_ext", versionEndExcluding="4.0.0"),
            _criterion(vulnerable=False, versionEndExcluding="5.0.0"))]}),
        _record(5, {"nodes": [_node(_criterion("2.10.0", product="EXAMPLE:ENGINE"))]}), total=5)
    calls = []
    client = _client(tmp_path, monkeypatch, [first, second, _Resp(400)], calls, api_key=None)
    with caplog.at_level("DEBUG", logger=nvd_mod.__name__):
        results = client.cves_for_product("example:engine", "2.10.0")
    assert [(r["id"], r["fixed"]) for r in results] == [
        ("CVE-2099-0004", ["2.11.0"]), ("CVE-2099-0005", [])]
    assert "unbounded=1" in caplog.text
    assert client.cves_for_product("example:engine", "2.10.0") == results
    assert [call["params"]["startIndex"] for call in calls] == [0, 3]
    assert client.cves_for_product("example:engine", "2.10.0", ttl_seconds=0) == results


def test_product_ignores_unverified_cache_even_on_failure(tmp_path, monkeypatch):
    old = tmp_path / "nvd_cpe" / "example_engine_2.10.0.json"
    old.parent.mkdir()
    old.write_text(json.dumps({"fetched_at": time.time(), "cves": [{"id": "CVE-2099-0001"}]}))
    client = _client(tmp_path, monkeypatch, [_Resp(400), _page()], [], api_key=None)
    assert client.cves_for_product("example:engine", "2.10.0") is None
    assert client.cves_for_product("example:engine", "2.10.0") == []


@pytest.mark.parametrize(("version", "criterion", "expected"), [
    ("2.1.0", _criterion(versionStartIncluding="2.1.0"), True),
    ("2.1.0", _criterion(versionStartExcluding="2.0.9", versionEndIncluding="2.1.1"), True),
    ("2.1.0", _criterion(versionStartIncluding="2.1.1", versionEndIncluding="2.1.2"), False),
    ("2.1.0", _criterion(versionStartExcluding="2.1.0"), False),
    ("2.1.0", _criterion(versionEndIncluding="2.1.0"), True),
    ("2.1.0", _criterion(versionEndExcluding="2.1.0"), False),
    ("2.1.0-rc1", _criterion(versionEndExcluding="2.1.0"), True),
    ("2.1.0", _criterion("2.1.0", "p4"), False),
    ("2.1.0-p4", _criterion("2.1.0", "p4"), True),
    ("2.1.0p5", _criterion("2.1.0", "p4"), False),
    ("2.1.0p5", _criterion("2.1.0", "*"), True),
    ("2.1.0p5", _criterion("2.1.0", "-"), False),
    ("2.1.0", _criterion("2.1.0", "-"), True),
    ("2.1.0", _criterion("2.1"), False),
    ("2.1.0", _criterion(versionStartIncluding="unknown"), False),
    ("2.1.0", _criterion(versionEndExcluding=3), False),
    ("2.1.0", _criterion(vulnerable="false", versionEndIncluding="2.1.0"), False),
])
def test_product_version_criteria(version, criterion, expected):
    fixed, unbounded = nvd_runtime_match([{"nodes": [_node(criterion)]}], "example:engine", version)
    assert unbounded == 0
    assert (fixed is not None) == expected
    if expected:
        fix = criterion.get("versionEndExcluding")
        assert fixed == ([fix] if fix else [])


def test_invalid_or_unsatisfied_branches_cannot_supply_fixes(tmp_path, monkeypatch):
    extra = _criterion(versionEndExcluding="4.0.0")
    platform = _criterion(product="other:platform", vulnerable=False)
    good = _criterion(versionEndExcluding="2.2.0")
    page = _page(
        _record(1, {"operator": "AND", "nodes": [_node(extra), _node(platform)]}),
        _record(2, {"nodes": [_node(_criterion(versionStartUnknown="1.0.0"))]}),
        _record(3, {"nodes": [None, _node(None, {"vulnerable": True, "criteria": 42})]}),
        _record(4, {"operator": "AND", "nodes": [_node(extra), _node(platform)]},
                {"nodes": [_node(good, good)]}))
    client = _client(tmp_path, monkeypatch, [page], [], api_key=None)
    results = client.cves_for_product("example:engine", "2.1.0")
    assert [(r["id"], r["fixed"]) for r in results] == [("CVE-2099-0004", ["2.2.0"])]


def test_only_satisfied_vulnerable_nodes_reach_runtime_findings(tmp_path, monkeypatch):
    from dkatchr.clients.runtime_advisories import RuntimeAdvisoryClient
    from dkatchr.config import RUNTIMES
    from dkatchr.core.runtime_inventory import runtime_findings

    monkeypatch.setitem(RUNTIMES, "sample", {"cpe": "example:engine", "eol": None})
    other = _criterion("2.1.0", product="example:application")
    platform = _criterion("2.1.0", vulnerable=False)
    match = _criterion(versionEndExcluding="2.2.0")
    miss = _criterion(versionStartExcluding="2.1.0", versionEndExcluding="2.3.0")
    page = _page(
        _record(1, {"operator": "AND", "nodes": [_node(other), _node(platform)]}),
        _record(2, {"nodes": [_node(match, miss, operator="AND")]}),
        _record(3, {"nodes": [_node(match, negate=True)]}),
        _record(4, {"operator": "AND", "nodes": [_node(match), _node(miss)]}),
        _record(5, {"negate": True, "nodes": [_node(match)]}),
        _record(6, {"operator": "AND", "nodes": [_node(match, miss), _node(_criterion("2.1.0"))]}))
    client = _client(tmp_path, monkeypatch, [page], [], api_key=None)
    advisories = RuntimeAdvisoryClient(nvd_client=client)
    inventory = [{"package": "sample", "ecosystem": "Runtime", "version": "2.1.0",
                  "version_source": "exact", "file": "runtime.version"}]
    rows = runtime_findings("example-org/sample-app", inventory, advisories.get, lambda _: [])
    assert [(r["vuln_id"], r["fix_versions"], r["advisory_sources"]) for r in rows] == [
        ("CVE-2099-0006", "2.2.0", "NVD")]
