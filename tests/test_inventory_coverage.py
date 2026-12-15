"""Coverage through the GitHub, scanner, on-disk cache, and CLI entry points."""

import threading
from types import SimpleNamespace

from dkatchr.clients.github import GitHubClient
from dkatchr.cli.run import _print_run_footer, _scan_batch
from dkatchr.core.scanner import Scanner
from dkatchr.storage.inventory_cache import InventoryCache


REPO = {"owner": {"login": "example"}, "name": "fixture", "full_name": "example/fixture",
        "default_branch": "main"}


class FixtureGitHub:
    def __init__(self, files):
        self.files = files
        self.reads = []

    def get_branch_sha(self, *_):
        return "commit"

    def get_repo_tree(self, *_):
        return [{"path": path, "type": "blob", "size": len(value) if isinstance(value, str) else 1}
                for path, value in self.files.items()]

    def fetch_file(self, owner, name, path, ref):
        assert ref == "commit"
        self.reads.append(path)
        value = self.files[path]
        if isinstance(value, Exception):
            raise value
        return value


def test_tree_recovery_splits_only_truncated_subtrees(monkeypatch, tmp_path):
    github = GitHubClient(10, 10)
    root = [{"type": "tree", "path": path, "sha": sha}
            for path, sha in [("app", "one"), ("lib", "two"), ("mirror", "one"), ("big", "four")]]
    calls = []
    blocks = {"root": root, "one": [{"type": "tree", "path": "nested", "sha": "three"}],
              "two": [], "three": [{"type": "blob", "path": "package.json", "sha": "blob"}],
              "four": [{"type": "tree", "path": "a", "sha": "one"}, {"type": "blob", "path": "Gemfile", "sha": "g"}]}

    def flat(obj, prefix=""):
        out = []
        for node in blocks[obj]:
            out.append({**node, "path": prefix + node["path"]})
            if node["type"] == "tree":
                out += flat(node["sha"], prefix + node["path"] + "/")
        return out

    def get(url, params=None):
        obj = url.rsplit("/", 1)[-1]
        calls.append((obj, params))
        if obj == "commit":
            data = {"tree": root[:1], "truncated": True, "sha": "root"}
        elif params:   # recursive listing of a subtree; "four" is too large for GitHub
            data = {"tree": flat(obj)[:1], "truncated": True} if obj == "four" else {"tree": flat(obj), "truncated": False}
        else:
            data = {"tree": blocks[obj], "truncated": False}
        return SimpleNamespace(json=lambda: data)

    monkeypatch.setattr(github, "get", get)
    tree = github.get_repo_tree("example", "fixture", "commit")
    rec = {"recursive": "1"}
    # One recursive request per top-level subtree (shared objects once); only the
    # truncated subtree is listed level by level.
    assert calls == [("commit", rec), ("root", None), ("one", rec), ("two", rec), ("four", rec),
                     ("four", None)]
    assert {n["path"] for n in tree if n["type"] == "blob"} == {
        "app/nested/package.json", "mirror/nested/package.json", "big/Gemfile", "big/a/nested/package.json"}

    monkeypatch.setattr(github, "get", lambda url, params=None: SimpleNamespace(json=lambda: (
        {"tree": root[:1], "truncated": True, "sha": "root"} if url.endswith("commit")
        else {"tree": flat(url.rsplit("/", 1)[-1]), "truncated": False} if params
        else {"tree": blocks[url.rsplit("/", 1)[-1]], "truncated": False})))
    del blocks["four"]
    root.pop()

    # A failed subtree still leaves known files scannable and forces a retry.
    files = FixtureGitHub({"app/nested/package.json": "{}", "mirror/nested/package.json": "{}"})
    monkeypatch.setattr(github, "get_branch_sha", files.get_branch_sha)
    monkeypatch.setattr(github, "fetch_file", files.fetch_file)
    del blocks["two"]
    cache = InventoryCache(str(tmp_path))
    scanner = Scanner(github, cache, {})
    first = scanner.scan_repo(REPO, "", False)
    assert first["tree_complete"] is False and len(files.reads) == 2
    assert cache.read_entry("example", "fixture")["tree_complete"] is False
    blocks["two"] = []
    second = scanner.scan_repo(REPO, "", False)
    assert second["tree_complete"] and not second["from_cache"]
    assert scanner.scan_repo(REPO, "", False)["from_cache"]


def test_failed_fetch_and_parse_survive_cache_then_recover(tmp_path):
    gh = FixtureGitHub({"a/requirements.txt": "demo==1.0", "b/uv.lock": OSError(),
                        "c/pom.xml": "<invalid", "d/package.json": "{", "e/requirements.txt": ""})
    cache = InventoryCache(str(tmp_path))
    scan = Scanner(gh, cache, {})
    result = scan.scan_repo(REPO, "", False)
    assert result["tree_complete"] and result["error"] is None
    assert [(r["package"], r["version_kind"]) for r in result["inventory"]] == [("demo", "exact")]
    assert result["unreadable_manifests"] == [
        {"path": "b/uv.lock", "reason": "fetch_failed"},
        {"path": "c/pom.xml", "reason": "parse_failed"},
        {"path": "d/package.json", "reason": "parse_failed"}]
    assert {r["ecosystem"] for r in result["unresolved_projects"]} == {"PyPI", "Maven", "npm"}
    assert cache.read("example", "fixture") is None
    entry = cache.read_entry("example", "fixture")
    for key in ("tree_complete", "unreadable_manifests", "unresolved_projects"):
        assert entry[key] == result[key]
    gh.files.update({"b/uv.lock": 'version=1\npackage=[]', "c/pom.xml": "<project/>", "d/package.json": "{}"})
    recovered = scan.scan_repo(REPO, "", False)
    assert not recovered["from_cache"] and recovered["unreadable_manifests"] == recovered["unresolved_projects"] == []
    calls = len(gh.reads)
    assert scan.scan_repo(REPO, "", False)["from_cache"] and len(gh.reads) == calls


def test_binary_lock_cached_as_unresolved_without_decoding(tmp_path):
    gh = FixtureGitHub({"ui/bun.lockb": bytes([0, 255, 254])})
    scan = Scanner(gh, InventoryCache(str(tmp_path)), {})
    for expected_cache in (False, True):
        result = scan.scan_repo(REPO, "", False)
        assert result["from_cache"] == expected_cache
        assert result["unresolved_projects"] == [
            {"path": "ui/bun.lockb", "ecosystem": "npm", "reason": "unsupported_binary_lockfile"}]
        assert result["unreadable_manifests"] == []
    assert not gh.reads


def test_range_resolution_and_missing_names_are_directory_local(tmp_path):
    gh = FixtureGitHub({
        "a/requirements.txt": "alpha>=1.0\nbeta\n",
        "b/requirements.txt": "alpha>=1.0",
        "c/requirements.txt": "beta",
        "c/pylock.toml": '[[packages]]\nname="beta"\nversion="2.1"',
        "d/Cargo.toml": '[dependencies]\ncrate = "^1.0"',
        "e/package.json": '{"dependencies":{"example":"*"}}',
    })

    class Resolver:
        SUPPORTED_ECOSYSTEMS = {"PyPI"}

        def get_graph(self, eco, name, version):
            return [{"name": name, "version": version, "deps": ["child"]},
                    {"name": "child", "version": "1.1", "deps": []}]

    result = Scanner(gh, InventoryCache(str(tmp_path)), {}, Resolver()).scan_repo(REPO, "", False)
    assert {p["path"] for p in result["unresolved_projects"]} == {
        "a/requirements.txt", "d/Cargo.toml", "e/package.json"}
    assert {r["version_kind"] for r in result["inventory"]} == {"inferred", "declared_minimum", "exact"}


def test_cli_coverage_even_with_zero_csv_rows(tmp_path, monkeypatch):
    gh = FixtureGitHub({"bun.lockb": b"", "requirements.txt": OSError()})
    cache = InventoryCache(str(tmp_path))
    args = SimpleNamespace(workers=1, full_rescan=True, no_runtimes=True, osv=False,
                           no_confusion=True, typosquat=False, reachability=False,
                           summary_every=0, output="fixture.csv")
    totals = dict.fromkeys(("incomplete", "unreadable", "unresolved", "rule_hits",
                            "rule_vuln", "fix_available_hits"), 0)
    totals["repos"] = 1
    lines, csv_rows = [], []
    monkeypatch.setattr("dkatchr.cli.run.log", lines.append)
    _scan_batch("fixture", [REPO], Scanner(gh, cache, {}), cache, args,
                SimpleNamespace(write_rows=csv_rows.extend), threading.Lock(), {}, totals, False)
    _print_run_footer(args, totals)
    assert csv_rows == []
    assert any("example/fixture: incomplete inventory coverage" in line for line in lines)
    assert any("incomplete repos=1, unreadable manifests=1, unresolved projects=2" in line for line in lines)


def test_cargo_lock_takes_precedence_only_in_its_own_project(tmp_path):
    gh = FixtureGitHub({
        "a/Cargo.toml": '[dependencies]\nexample = "^1.0.0"',
        "a/Cargo.lock": '[[package]]\nname="example"\nversion="1.5.0"\nsource="registry+https://index.invalid"',
        "b/Cargo.toml": '[dependencies]\nexample = "^1.0.0"',
    })
    result = Scanner(gh, InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert {(r["file"], r["version"], r["version_kind"]) for r in result["inventory"]} == {
        ("a/Cargo.lock", "1.5.0", "exact"), ("b/Cargo.toml", "1.0.0", "declared_minimum")}
    assert [p["path"] for p in result["unresolved_projects"]] == ["b/Cargo.toml"]


def test_versionless_pylock_source_and_unreadable_lock_syntax(tmp_path):
    gh = FixtureGitHub({
        "pylock.toml": '[[packages]]\nname="example"\ndirectory={path="example"}\n'
                       '[[packages]]\nname="example"\nversion="1.0"\n'
                       '[[packages]]\nname="vcs-example"\nvcs={type="git",url="https://git.invalid/p",commit-id="abc"}',
        "tool/yarn.lock": "malformed text",
        "tool/poetry.lock": '[[package]]\nname="unfinished',
    })
    result = Scanner(gh, InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert {p["path"] for p in result["unresolved_projects"]} == set(gh.files)
    assert {p["path"] for p in result["unreadable_manifests"]} == {"tool/yarn.lock", "tool/poetry.lock"}
    assert {r["package"]: r["version"] for r in result["inventory"]} == {"vcs-example": "abc", "example": "1.0"}
