"""Coverage through the GitHub, scanner, on-disk cache, and CLI entry points."""

import base64
import threading
from codecs import BOM_UTF8, BOM_UTF16_BE, BOM_UTF16_LE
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


def test_vendored_manifest_keeps_dependencies_but_only_app_supplies_runtime(tmp_path):
    app = "apps/site/package.json"
    widget = "apps/site/wwwroot/lib/sample-widget/package.json"
    github = FixtureGitHub({
        app: '{"engines":{"node":"22.1.0"}}',
        widget: '{"engines":{"node":">=4.0.0"},"dependencies":{"sample-helper":"1.2.3"}}',
    })
    scanner = Scanner(github, InventoryCache(str(tmp_path)), {})
    for warm in (False, True):
        result = scanner.scan_repo(REPO, "", False)
        assert result["from_cache"] is warm
        assert {(r["file"], r["package"], r["version"]) for r in result["inventory"]} == {
            (app, "node", "22.1.0"),
            (widget, "sample-helper", "1.2.3"),
        }


def test_empty_manifests_skip_parsers_and_survive_cache(tmp_path, monkeypatch):
    blanks = {
        f"blank-{i}/{name}": text
        for i, text in enumerate(("", " \t\r\n", "\ufeff", "\ufeff \n", "\ufffe\t"))
        for name in ("app.csproj", "pom.xml", "package.json", "requirements.txt")
    }
    blanks[".python-version"] = "   "
    gh = FixtureGitHub({"valid/requirements.txt": "sample==1.2", "valid/pom.xml": "<project/>", **blanks})
    cache = InventoryCache(str(tmp_path))
    scanner = Scanner(gh, cache, {})
    events = []

    # Even parsers that silently accept blanks must never see those paths.
    from dkatchr.core import scanner as module
    from unittest.mock import Mock
    file_parser = Mock(wraps=module.extract_file_inventory)
    runtime_parser = Mock(wraps=module.extract_runtime_inventory)
    project_parser = Mock(wraps=module.extract_project_inventory)
    monkeypatch.setattr(module, "extract_file_inventory", file_parser)
    monkeypatch.setattr(module, "extract_runtime_inventory", runtime_parser)
    monkeypatch.setattr(module, "extract_project_inventory", project_parser)

    for warm in (False, True):
        result = scanner.scan_repo(REPO, "", False, events.append)
        assert result["from_cache"] is warm
        assert result["empty_manifests"] == sorted(blanks)
        assert result["unreadable_manifests"] == result["unresolved_projects"] == []
        assert [(r["package"], r["version"]) for r in result["inventory"]] == [("sample", "1.2")]
    assert cache.read("example", "fixture") == result["inventory"]
    file_parser.assert_called_once_with("valid/requirements.txt", "sample==1.2")
    assert [call.args[0] for call in runtime_parser.call_args_list] == ["valid/requirements.txt", "valid/pom.xml"]
    assert project_parser.call_args.args[0] == {"Maven": {"valid/pom.xml": "<project/>"}}
    assert max(e["fetched"] for e in events if "fetched" in e) == len(gh.files)


def test_manifest_bytes_via_contents_and_blob_fallback(tmp_path, monkeypatch):
    files = {
        "app.csproj": BOM_UTF16_LE,
        "pom.xml": BOM_UTF16_BE,
        "package.json": BOM_UTF8,
        "requirements.txt": b"",
        "valid/requirements.txt": BOM_UTF16_BE + "sample==1.2".encode("utf-16-be"),
        "broken/app.csproj": BOM_UTF16_LE + "<invalid".encode("utf-16-le"),
        "broken/package.json": BOM_UTF8 + b"{",
        "broken/pom.xml": b"<invalid",
        "missing/package.json": b"",
        "invalid/package.json": b"\xff",
    }
    github = GitHubClient(10, 10)
    tree = [{"path": path, "type": "blob", "size": 10 if path.startswith("missing/") else len(data)}
            for path, data in files.items()]
    monkeypatch.setattr(github, "get_branch_sha", lambda *_: "commit")
    monkeypatch.setattr(github, "get_repo_tree", lambda *_: tree)

    def get(url, params=None):
        if url.endswith("/contents/pom.xml"):
            return SimpleNamespace(json=lambda: {"encoding": "none", "sha": "blob", "size": 2})
        path = "pom.xml" if url.endswith("/git/blobs/blob") else url.split("/contents/")[1]
        return SimpleNamespace(json=lambda: {"content": base64.b64encode(files[path]).decode()})

    monkeypatch.setattr(github, "get", get)
    result = Scanner(github, InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", True)
    assert result["empty_manifests"] == ["app.csproj", "package.json", "pom.xml", "requirements.txt"]
    assert [(r["package"], r["version"]) for r in result["inventory"]] == [("sample", "1.2")]
    assert result["unreadable_manifests"] == [
        {"path": "broken/app.csproj", "reason": "parse_failed"},
        {"path": "broken/package.json", "reason": "parse_failed"},
        {"path": "broken/pom.xml", "reason": "parse_failed"},
        {"path": "invalid/package.json", "reason": "fetch_failed"},
        {"path": "missing/package.json", "reason": "fetch_failed"},
    ]


def test_direct_inventory_readers_skip_blank_text():
    from dkatchr.core.inventory import extract_file_inventory, extract_maven_project_inventory, extract_project_inventory
    from dkatchr.parsers._diagnostics import collect_issues
    from dkatchr.parsers.runtime import extract_runtime_inventory

    issues = []
    with collect_issues() as parsed:
        assert extract_file_inventory("package.json", "\ufeff \t") == []
        assert extract_runtime_inventory("package.json", "\ufeff \t") == []
    assert not parsed.malformed
    assert extract_maven_project_inventory({"pom.xml": "\ufeff"}, issues) == []
    assert extract_project_inventory({"NuGet": {"app.csproj": "  "}}, None, issues) == []
    assert issues == []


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
    gh = FixtureGitHub({
        "bun.lockb": b"", "requirements.txt": OSError(),
        "go.work": "use ./absent\nuse ./another",
        "lib.csproj": '<Project><ItemGroup><PackageReference Include="First"/>'
                      '<PackageReference Include="Second"/></ItemGroup></Project>',
    })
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
    assert any("incomplete repos=1, unreadable manifests=1, unresolved projects=4" in line for line in lines)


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


def test_incomplete_tree_keeps_build_diagnostics_and_recovers(tmp_path):
    from dkatchr.clients.github import IncompleteTree

    class PartialGitHub(FixtureGitHub):
        complete = False

        def get_repo_tree(self, *args):
            tree = super().get_repo_tree(*args)
            if not self.complete:
                raise IncompleteTree(tree)
            return tree

    github = PartialGitHub({
        "build.gradle.kts": "dependencies { implementation(libs.missing) }",
        "go.work": "use ./missing",
        "pom.xml": "<project><dependencies><dependency><groupId>fixture</groupId>"
                   "<artifactId>missing</artifactId></dependency></dependencies></project>",
        "lib.csproj": "<broken",
        "Directory.Build.props": OSError(),
        "uv.lock": '[[package]]\nname="fixture"\nversion="1"\nsource={registry="https://example.invalid"}',
    })
    cache = InventoryCache(str(tmp_path))
    scanner = Scanner(github, cache, {})
    result = scanner.scan_repo(REPO, "", False)
    assert not result["tree_complete"]
    assert [(r["package"], r["version_kind"]) for r in result["inventory"]] == [("fixture", "exact")]
    assert {(p["path"], p["ecosystem"], p["reason"]) for p in result["unresolved_projects"]} == {
        ("build.gradle.kts", "Maven", "Unresolved Gradle dependency declaration"),
        ("go.work", "Go", "Workspace member unavailable"),
        ("pom.xml", "Maven", "Unresolved dependency version for fixture:missing"),
        ("lib.csproj", "NuGet", "parse_failed"),
        ("Directory.Build.props", "NuGet", "fetch_failed"),
        ("lib.csproj", "NuGet", "MSBuild project or import unavailable"),
    }
    assert {p["path"] for p in result["unreadable_manifests"]} == {"lib.csproj", "Directory.Build.props"}
    entry = cache.read_entry("example", "fixture")
    assert entry["sha"] == "commit"
    for key in ("tree_complete", "unreadable_manifests", "unresolved_projects"):
        assert entry[key] == result[key]

    github.complete = True
    github.files.update({"build.gradle.kts": "dependencies {}", "go.work": "use ./member",
                         "member/go.mod": "module fixture.invalid/member", "pom.xml": "<project/>",
                         "lib.csproj": "<Project/>", "Directory.Build.props": "<Project/>"})
    recovered = scanner.scan_repo(REPO, "", False)
    assert recovered["tree_complete"] and not recovered["from_cache"]
    assert recovered["unreadable_manifests"] == recovered["unresolved_projects"] == []
    assert scanner.scan_repo(REPO, "", False)["from_cache"]


def test_coverage_respects_gradle_configuration_and_nuget_directory(tmp_path):
    project = '<Project><ItemGroup><PackageReference Include="Fixture"/></ItemGroup></Project>'
    github = FixtureGitHub({
        "app/build.gradle": "dependencies { implementation 'fixture:lib:1' }",
        "app/gradle.lockfile": "fixture:lib:2=testRuntimeClasspath",
        "one/lib.csproj": project, "two/lib.csproj": project,
        "one/lib.deps.json": '{"libraries":{"fixture/2":{"type":"package"}}}',
    })
    result = Scanner(github, InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert [(p["path"], p["reason"]) for p in result["unresolved_projects"]] == [
        ("app/build.gradle", "no_resolved_version"),
        ("two/lib.csproj", "Unresolved PackageReference version for Fixture"),
    ]


def test_go_coverage_for_pruned_workspace_and_legacy_module(tmp_path):
    files = {
        "go.work": "go 1.23\nuse ./app\nuse ./lib",
        "app/go.mod": """module fixture.invalid/app
go 1.17
require (
    fixture.invalid/lib v1.0.0
    fixture.invalid/local v1.1.0
    fixture.invalid/shared v1.0.0 // indirect
)
replace fixture.invalid/local => ../local""",
        "lib/go.mod": "module fixture.invalid/lib\ngo 1.23\nrequire fixture.invalid/shared v1.4.0",
        "old/go.mod": "module fixture.invalid/old\ngo 1.16\nrequire fixture.invalid/shared v1.4.0",
        "old/go.sum": "fixture.invalid/shared v1.4.0 h1:current\nfixture.invalid/extra v1.0.0 h1:stale",
    }
    result = Scanner(FixtureGitHub(files), InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert result["unresolved_projects"] == [{"path": "old/go.mod", "ecosystem": "Go", "reason": "no_resolved_version"}]
    deps = {r["package"]: r for r in result["inventory"] if r["ecosystem"] == "Go"}
    # The Go 1.16 module's go.sum-only module stays visible, with an inferred version.
    extra = deps.pop("fixture.invalid/extra")
    assert (extra["version"], extra["version_kind"], extra["file"]) == ("v1.0.0", "inferred", "old/go.mod")
    assert set(deps) == {"fixture.invalid/shared", "fixture.invalid/local", "fixture.invalid/lib"}
    shared = deps["fixture.invalid/shared"]
    assert (shared["version"], shared["version_kind"], shared["version_source"]) == ("v1.4.0", "exact", "resolved")
    assert shared["file"] in ("app/go.mod", "lib/go.mod")
    assert deps["fixture.invalid/local"]["origin"] == "path"
    assert deps["fixture.invalid/lib"]["origin"] == "workspace"


def test_nuget_templates_and_restored_sibling_keep_directory_package_sets(tmp_path):
    files = {
        "Directory.Packages.props": """<Project><ItemGroup>
          <PackageVersion Include="Shared" Version="2.0"/>
        </ItemGroup></Project>""",
        "templates/Directory.Build.props": """<Project><PropertyGroup>
          <Preview>1.0.0-pre.3</Preview></PropertyGroup></Project>""",
        "service/packages.lock.json": """{"dependencies":{"tfm":{
          "Shared":{"type":"Direct","resolved":"2.0"},
          "Leaf":{"type":"Transitive","resolved":"3.0"}}}}""",
        "service/app.csproj": "<Project/>",
    }
    for path in ("templates/one/one.csproj", "templates/two/two.csproj"):
        files[path] = """<Project><ItemGroup>
          <PackageReference Include="Shared"/>
          <PackageReference Include="Preview" Version="$(Preview)"/>
        </ItemGroup></Project>"""

    class Resolver:
        SUPPORTED_ECOSYSTEMS = {"NuGet"}

        def get_graph(self, ecosystem, package, version):
            if package == "Shared":
                return [{"deps": ["Leaf"]}, {"name": "Leaf", "version": "3.0", "deps": []}]
            return None

    scanner = Scanner(FixtureGitHub(files), InventoryCache(str(tmp_path)), {}, transitive_resolver=Resolver())
    result = scanner.scan_repo(REPO, "", False)
    by_file = {}
    for row in result["inventory"]:
        for path in row.get("source_files", [row["file"]]):
            by_file.setdefault(path, set()).add((row["ecosystem"], row["package"], row["version"]))
    locked = {("NuGet", "Shared", "2.0"), ("NuGet", "Leaf", "3.0")}
    template = locked | {("NuGet", "Preview", "1.0.0-pre.3")}
    assert by_file == {"service/packages.lock.json": locked, "templates/one/one.csproj": template,
                       "templates/two/two.csproj": template}
    assert len(result["inventory"]) == 3
    rows = {r["package"]: r for r in result["inventory"]}
    assert rows["Leaf"]["file"] == "service/packages.lock.json"
    assert rows["Shared"]["file"].endswith(".csproj")
    assert rows["Shared"]["version_source"] == rows["Leaf"]["version_source"] == "resolved"
    assert result["unresolved_projects"] == [
        {"path": path, "ecosystem": "NuGet", "reason": "no_resolved_version"}
        for path in ("templates/one/one.csproj", "templates/two/two.csproj")]


def test_compose_variants_keep_images_alongside_gradle_inventory(tmp_path):
    files = {
        "deploy/docker-compose.tracing.agent.yml": "services:\n  app:\n    image: registry.invalid/agent:1.2",
        "deploy/docker-compose.storage.yml": "services:\n  db:\n    image: registry.invalid/store:3.4",
        "gradle.lockfile": "\n".join(f"fixture:library-{n}:1=runtimeClasspath" for n in range(20)),
    }
    scanner = Scanner(FixtureGitHub(files), InventoryCache(str(tmp_path)), {})
    for warm in (False, True):
        result = scanner.scan_repo(REPO, "", False)
        assert result["from_cache"] is warm
        assert len(result["inventory"]) == 22
        assert [(r["file"], r["package"], r["version"]) for r in result["inventory"]
                if r["ecosystem"] == "ContainerImage"] == [
            ("deploy/docker-compose.tracing.agent.yml", "registry.invalid/agent", "1.2"),
            ("deploy/docker-compose.storage.yml", "registry.invalid/store", "3.4"),
        ]


def test_package_manager_scan_to_osv_and_coverage(tmp_path):
    from pathlib import Path
    from unittest.mock import Mock

    from dkatchr.core.osv_enrichment import osv_enrich, osv_rows_for_repo

    root = Path(__file__).parent / "fixtures" / "ecosystems"
    files = {p.relative_to(root).as_posix(): p.read_text() for p in root.rglob("*") if p.is_file()}
    files["separate/vcpkg.json"] = files["vcpkg/vcpkg.json"]
    files["separate/vcpkg-configuration.json"] = files["vcpkg/vcpkg-configuration.json"]
    result = Scanner(FixtureGitHub(files), InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert result["error"] is None and not result["unreadable_manifests"]
    assert {(d["path"], d["reason"]) for d in result["unresolved_projects"]} == {
        ("stack/stack.yaml.lock", "stack_snapshot_packages_unavailable"),
        ("vcpkg/vcpkg.json", "no_resolved_version"), ("separate/vcpkg.json", "no_resolved_version")}
    inventory = result["inventory"]
    ports = {r["package"]: r for r in inventory if r["ecosystem"] == "vcpkg" and r["version_kind"] == "exact"}
    assert set(ports) == {"orbit", "orbit-leaf", "orbit-tool"}
    assert ports["orbit"]["depends_on"] == ["orbit-leaf", "orbit-tool"] and ports["orbit"]["direct"]
    assert ports["orbit"]["version"] == "1.4" and ports["orbit"]["port_version"] == 2
    assert ports["orbit"]["registry_baseline"] == "a" * 40
    minimum, = [r for r in inventory if r["ecosystem"] == "vcpkg" and r["package"] == "orbit"
                and r["version_kind"] == "declared_minimum"]
    assert minimum["requirement"] == ">=1.0#2" and minimum["version"] == "1.0"
    assert minimum["file"] == "separate/vcpkg.json"
    assert all(r["origin"] == "path" for r in inventory if r["package"] == "orbit-local" and r["ecosystem"] == "vcpkg")

    osv = Mock()
    osv.get_cached_ids.return_value = None
    osv.query_batch.side_effect = lambda batch: [[] for _ in batch]
    osv_enrich({"example/fixture": inventory}, osv)
    queried = {t for call in osv.query_batch.call_args_list for t in call.args[0]}
    assert {t[0] for t in queried} == {"SwiftURL", "Pub", "ConanCenter", "vcpkg", "Hex", "Hackage", "CRAN"}
    assert ("SwiftURL", "git.example.invalid/synthetic/OrbitKit", "1.2.0") in queried
    assert ("vcpkg", "orbit", "1.4") in queried
    assert all(t[1] not in {"orbit_private", "orbit_test", "orbit_sdk", "orbitLocal", "orbit-local"} for t in queried)
    # Even a cache hit for a different project's public package cannot annotate these rows.
    excluded = [r for r in inventory if r["ecosystem"] == "CocoaPods" or
                r["origin"] != "registry" and r["ecosystem"] != "SwiftURL"]
    poison = {(r["ecosystem"], r["package"], r["version"]): [{"id": "EXAMPLE-1"}] for r in excluded}
    assert osv_rows_for_repo("example/fixture", excluded, poison) == []


def test_new_project_markers_and_broken_locks_are_directory_local(tmp_path):
    markers = {"Package.swift": "SwiftURL", "Podfile": "CocoaPods", "pubspec.yaml": "Pub",
               "conanfile.txt": "ConanCenter", "mix.exs": "Hex", "cabal.project": "Hackage",
               "stack.yaml": "Hackage", "renv/activate.R": "CRAN"}
    locks = {"Package.resolved": "SwiftURL", "Podfile.lock": "CocoaPods", "pubspec.lock": "Pub",
             "conan.lock": "ConanCenter", "mix.lock": "Hex", "cabal.project.freeze": "Hackage",
             "stack.yaml.lock": "Hackage", "renv.lock": "CRAN", "vcpkg.json": "vcpkg"}
    files = {f"missing/{k}": "" for k in markers} | {f"broken/{k}": "{" for k in locks}
    gh = FixtureGitHub(files)
    result = Scanner(gh, InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert {(d["path"], d["ecosystem"], d["reason"]) for d in result["unresolved_projects"]} == (
        {(f"missing/{k}", v, "missing_lockfile") for k, v in markers.items()} |
        {(f"broken/{k}", v, "parse_failed") for k, v in locks.items()})
    assert {d["path"] for d in result["unreadable_manifests"]} == {f"broken/{k}" for k in locks}


def test_partial_swift_lock_and_unknown_config_preserve_inventory(tmp_path):
    import json

    pins = [{"kind": "remoteSourceControl", "location": "https://git.example.invalid/fixture/Orbit.git",
             "state": {"revision": "a" * 40}},
            {"kind": "registry", "identity": "example.orbit", "state": {"version": "2.0.0"}}]
    files = {"Package.resolved": json.dumps({"pins": pins, "version": 3}),
             "vcpkg.json": '{"dependencies":["orbit"]}', "vcpkg-configuration.json": "{"}
    result = Scanner(FixtureGitHub(files), InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert {(d["path"], d["reason"]) for d in result["unresolved_projects"]} == {
        ("Package.resolved", "swift_revision_without_version"),
        ("Package.resolved", "swift_source_without_repository_url"),
        ("vcpkg.json", "no_resolved_version"), ("vcpkg-configuration.json", "parse_failed")}
    assert {(r["package"], r["origin"]) for r in result["inventory"]} == {
        ("git.example.invalid/fixture/Orbit", "git"), ("example.orbit", "unknown"), ("orbit", "unknown")}


def test_standalone_cabal_and_registry_only_vcpkg_lock(tmp_path):
    files = {"a/orbit.cabal": "", "b/stack.yaml": "", "b/stack.yaml.lock": "packages: []\nsnapshots: []",
             "b/member/orbit.cabal": "", "c/vcpkg.json": '{"dependencies":["orbit"]}',
             "c/vcpkg_installed/vcpkg/vcpkg-lock.json": '{"https://git.example.invalid/registry":{"HEAD":"abc"}}'}
    result = Scanner(FixtureGitHub(files), InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert {(r["path"], r["reason"]) for r in result["unresolved_projects"]} == {
        ("a/orbit.cabal", "missing_lockfile"), ("c/vcpkg.json", "no_resolved_version")}
    port, = result["inventory"]
    assert port["version_source"] == "declared" and port["version"] == ""


def test_vcpkg_identical_minimum_and_installed_version_keep_their_evidence(tmp_path):
    files = {"locked/vcpkg.json": '{"dependencies":["orbit"]}',
             "locked/vcpkg_installed/vcpkg/status":
                 "Package: orbit\nVersion: 1.2\nArchitecture: x64-fixture\nStatus: install ok installed",
             "unlocked/vcpkg.json": '{"dependencies":[{"name":"orbit","version>=":"1.2"}]}'}
    result = Scanner(FixtureGitHub(files), InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    assert {(r["file"], r["version"], r["version_kind"]) for r in result["inventory"]} == {
        ("locked/vcpkg_installed/vcpkg/status", "1.2", "exact"),
        ("unlocked/vcpkg.json", "1.2", "declared_minimum")}
    assert [d["path"] for d in result["unresolved_projects"]] == ["unlocked/vcpkg.json"]


def test_maven_profile_chain_survives_scan_cache_and_findings(tmp_path):
    from dkatchr.core.osv_enrichment import osv_rows_for_repo
    from dkatchr.output.schema import RESULT_FIELDS

    pom = """<project><profiles><profile><id>extra</id>
      <activation><activeByDefault>false</activeByDefault></activation>
      <dependencies><dependency><groupId>fixture</groupId><artifactId>root</artifactId>
        <version>1</version></dependency></dependencies>
    </profile></profiles></project>"""
    gh = FixtureGitHub({"module/pom.xml": pom})
    calls = []

    def graph(*key):
        calls.append(key)
        return [{"name": "fixture:root", "version": "1", "deps": ["fixture:middle"]},
                {"name": "fixture:middle", "version": "2", "deps": ["fixture:child"]},
                {"name": "fixture:child", "version": "3", "deps": ["fixture:leaf"]},
                {"name": "fixture:leaf", "version": "4", "deps": []}]

    resolver = SimpleNamespace(get_graph=graph, SUPPORTED_ECOSYSTEMS={"Maven"})
    scanner = Scanner(gh, InventoryCache(str(tmp_path)), {}, transitive_resolver=resolver)
    cold = scanner.scan_repo(REPO, "", False)
    warm = scanner.scan_repo(REPO, "", False)
    assert warm["from_cache"] and warm["inventory"] == cold["inventory"]
    assert calls == [("Maven", "fixture:root", "1")]
    rows = warm["inventory"]
    assert {r["package"]: r["version_source"] for r in rows} == {
        "fixture:root": "declared", "fixture:middle": "transitive",
        "fixture:child": "transitive", "fixture:leaf": "transitive"}
    assert all(r["conditional"] == "profile:extra" for r in rows)
    findings = osv_rows_for_repo(REPO["full_name"], rows,
                                 {("Maven", "fixture:leaf", "4"): [{"id": "TEST-1"}]})
    assert "conditional" in RESULT_FIELDS
    assert [r["conditional"] for r in findings] == ["profile:extra"]


def test_default_module_wins_over_conditional_module_during_deduplication(tmp_path):
    deps = """<dependencies><dependency><groupId>fixture</groupId><artifactId>root</artifactId>
        <version>1</version></dependency></dependencies>"""
    gh = FixtureGitHub({
        "a/pom.xml": f"<project><profiles><profile><id>extra</id>{deps}</profile></profiles></project>",
        "b/pom.xml": f"<project>{deps}</project>",
    })
    result = Scanner(gh, InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    row, = result["inventory"]
    assert row["file"] == "b/pom.xml"
    assert "conditional" not in row


def test_maven_parent_pin_preserves_child_profile_attribution(tmp_path):
    parent = """<project><groupId>fixture</groupId><artifactId>parent</artifactId><version>1</version>
      <dependencyManagement><dependencies><dependency>
        <groupId>fixture</groupId><artifactId>lib</artifactId><version>2</version>
      </dependency></dependencies></dependencyManagement>
    </project>"""
    child = """<project><parent><groupId>fixture</groupId><artifactId>parent</artifactId>
      <version>1</version></parent><artifactId>module</artifactId>
      <profiles><profile><id>extra</id><dependencies><dependency>
        <groupId>fixture</groupId><artifactId>lib</artifactId>
      </dependency></dependencies></profile></profiles>
    </project>"""
    gh = FixtureGitHub({"pom.xml": parent, "module/pom.xml": child})
    result = Scanner(gh, InventoryCache(str(tmp_path)), {}).scan_repo(REPO, "", False)
    row, = result["inventory"]
    assert (row["file"], row["version_source"], row["version"], row["conditional"]) == (
        "module/pom.xml", "declared", "2", "profile:extra")
