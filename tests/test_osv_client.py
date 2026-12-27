"""Offline replay of https://github.com/google/osv.dev/blob/master/docs/api/post-v1-querybatch.md"""
import json
import shutil
import time
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from dkatchr.clients import osv
from dkatchr.core.osv_enrichment import osv_enrich, osv_rows_for_repo

FIXTURES = Path(__file__).parent / "fixtures" / "osv"
BATCH = json.loads((FIXTURES / "querybatch.json").read_text())
CURRENT = json.loads((FIXTURES / "backports.json").read_text())
VID = CURRENT["id"]
OLD = {
    "id": VID,
    "modified": "2026-06-05T12:00:00Z",
    "affected": [{
        "package": CURRENT["affected"][0]["package"],
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.0.5"}]}],
    }],
}
QUERY = ("npm", "example-library", "1.4.2")
OTHER = (*QUERY[:2], "4.0.5")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(osv.requests, "get", Mock(side_effect=AssertionError("unexpected GET")))
    monkeypatch.setattr(osv.requests, "post", Mock(side_effect=AssertionError("unexpected POST")))
    return osv.OSVClient(str(tmp_path), ttl_seconds=86400, rps=10, burst=10)


def test_rescan_reports_new_backports(client, monkeypatch):
    repo = "example-org/sample-app"
    inventory = [dict(ecosystem=QUERY[0], package=QUERY[1], version=QUERY[2],
                      file="package-lock.json", version_source="resolved")]
    get = Mock(side_effect=[OLD, CURRENT])
    post = Mock(side_effect=[{"results": [{"vulns": [{"id": VID, "modified": OLD["modified"]}]}]},
                             {"results": BATCH["results"][:1]}])
    monkeypatch.setattr(client, "_get", get)
    monkeypatch.setattr(client, "_post", post)

    def fixes():
        records = osv_enrich({repo: inventory}, client)
        row, = osv_rows_for_repo(repo, inventory, records)
        return row["fix_versions"]

    assert fixes() == "4.0.5"
    client.ttl = -1
    assert fixes() == "1.4.9,2.3.7,3.2.6,4.0.5"
    client.ttl = 86400
    assert fixes() == "1.4.9,2.3.7,3.2.6,4.0.5"
    assert get.call_count == 2
    assert post.call_count == 2


def test_newest_batch_survives_older_answer_and_restart(client, tmp_path, monkeypatch):
    monkeypatch.setattr(client, "_get", Mock(return_value=OLD))
    assert client.get_vuln(VID) == OLD
    monkeypatch.setattr(client, "_post", Mock(side_effect=[
        BATCH, {"results": [{"vulns": [{"id": VID, "modified": OLD["modified"]}]}]},
    ]))
    ids = client.query_batch([QUERY, OTHER])
    assert ids == [[VID], []]
    client.set_cached_ids(*QUERY, ids[0])
    earlier = (*QUERY[:2], "1.4.1")
    client.set_cached_ids(*earlier, client.query_batch([earlier])[0])
    client.save_index()

    # Use a separate cache root so only the on-disk index can supply the hint.
    restored = tmp_path / "restored"
    shutil.copytree(client.vuln_dir, restored / "vulns")
    shutil.copy(client.index_path, restored)
    restarted = osv.OSVClient(str(restored), ttl_seconds=86400, rps=10, burst=10)
    assert restarted.get_cached_ids(*QUERY) == [VID]
    get = Mock(return_value=CURRENT)
    monkeypatch.setattr(restarted, "_get", get)
    assert restarted.get_vuln(VID) == CURRENT
    assert restarted.get_vuln(VID) == CURRENT
    get.assert_called_once_with(f"/vulns/{VID}")


def test_clients_sharing_cache_see_unsaved_batches_and_use_record_revision(client, tmp_path, monkeypatch):
    other = osv.OSVClient(str(tmp_path), ttl_seconds=86400, rps=10, burst=10)
    monkeypatch.setattr(other, "_post", Mock(return_value=BATCH))
    get = Mock(side_effect=[OLD, OLD, CURRENT])
    monkeypatch.setattr(client, "_get", get)
    assert client.get_vuln(VID) == OLD
    other.query_batch([QUERY, OTHER])
    # The detail endpoint can lag behind the batch. It must remain due.
    assert client.get_vuln(VID) == OLD
    assert client.get_vuln(VID) == CURRENT
    assert client.get_vuln(VID) == CURRENT
    assert get.call_count == 3


def test_same_or_equivalent_modified_is_a_cache_hit(client, monkeypatch):
    get = Mock(return_value=CURRENT)
    monkeypatch.setattr(client, "_get", get)
    assert client.get_vuln(VID) == CURRENT
    for value in (CURRENT["modified"], "2026-06-05T14:00:00.123456+02:00", None, "invalid"):
        response = {"results": [{"vulns": [{"id": VID, "modified": value}]}]}
        monkeypatch.setattr(client, "_post", Mock(return_value=response))
        assert client.query_batch([QUERY]) == [[VID]]
        assert client.get_vuln(VID) == CURRENT
    get.assert_called_once()


def test_max_age_uses_fetch_time_even_without_batches(client, monkeypatch):
    clock = Mock(return_value=1000)
    monkeypatch.setattr(osv.time, "time", clock)
    monkeypatch.setattr(osv, "OSV_RECORD_MAX_AGE", 100)
    monkeypatch.setattr(client, "_get", Mock(side_effect=[OLD, CURRENT]))
    assert client.get_vuln(VID) == OLD
    clock.return_value = 1099
    assert client.get_vuln(VID) == OLD
    clock.return_value = 1101
    assert client.get_vuln(VID) == CURRENT
    assert client.get_vuln(VID) == CURRENT


@pytest.mark.parametrize("failure", [
    None, requests.Timeout(), ValueError(), RuntimeError(), {"id": "EXAMPLE-OTHER"},
    {"id": VID}, {**OLD, "modified": "2026-01-01T00:00:00Z"},
])
def test_failed_refresh_logs_once_and_remains_due(client, monkeypatch, failure):
    log = Mock()
    monkeypatch.setattr(osv, "log", log)
    monkeypatch.setattr(client, "_get", Mock(side_effect=[OLD, failure, None, CURRENT]))
    monkeypatch.setattr(client, "_post", Mock(return_value=BATCH))
    assert client.get_vuln(VID) == OLD
    client.query_batch([QUERY, OTHER])
    path = Path(client._vuln_path(VID))
    before = path.read_bytes()
    assert client.get_vuln(VID) == OLD
    assert client.get_vuln(VID) == OLD
    log.assert_called_once()
    assert path.read_bytes() == before
    assert client.get_vuln(VID) == CURRENT


def test_legacy_record_is_revalidated_only_when_used(client, tmp_path, monkeypatch):
    path = Path(client._vuln_path(VID))
    path.write_text(json.dumps(OLD))
    Path(client.index_path).write_text(json.dumps({
        "|".join(QUERY): {"vuln_ids": [VID], "queried_at": int(time.time())},
    }))
    restarted = osv.OSVClient(str(tmp_path), ttl_seconds=86400, rps=10, burst=10)
    assert restarted.get_cached_ids(*QUERY) == [VID]
    get = Mock(side_effect=[None, CURRENT])
    monkeypatch.setattr(restarted, "_get", get)
    assert restarted.get_vuln(VID) == OLD
    assert restarted.get_vuln(VID) == CURRENT
    assert restarted.get_vuln(VID) == CURRENT
    assert get.call_count == 2


def test_http_retries_emit_one_fallback_warning(client, monkeypatch):
    Path(client._vuln_path(VID)).write_text(json.dumps(OLD))
    log = Mock()
    monkeypatch.setattr(osv, "log", log)
    monkeypatch.setattr(osv.time, "sleep", Mock())
    osv.requests.get.side_effect = requests.Timeout()
    assert client.get_vuln(VID) == OLD
    assert osv.requests.get.call_count > 1
    log.assert_called_once()
