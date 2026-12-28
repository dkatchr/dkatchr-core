"""Synthetic multi-file build projects and the public scanner/cache seam."""
import json

import pytest
import requests

from dkatchr.clients.maven_pom import MavenPomClient
from dkatchr.core.inventory import extract_file_inventory, extract_maven_project_inventory
from dkatchr.core.scanner import Scanner
from dkatchr.parsers.go import resolve_go_project
from dkatchr.parsers.gradle import resolve_gradle_project
from dkatchr.parsers.maven import resolve_maven_project
from dkatchr.parsers.nuget import resolve_nuget_project
from dkatchr.storage.inventory_cache import InventoryCache


def versions(rows):
    return {(r["package"], r["version"]) for r in rows}


def test_gradle_locks_and_catalogs_are_scoped_to_consumers():
    catalog = """
[versions]
core = "1.4"
[libraries]
sample-core = { module = "fixture:core", version.ref = "core" }
sample-extra = { group = "fixture", name = "extra", version = "2.0" }
unused = "fixture:unused:0.1"
"""
    files = {
        "gradle/libs.versions.toml": catalog,
        "gradle.properties": "bomVersion=3.0\nmajor=1",
        "lib/build.gradle.kts": '''dependencies {
            implementation(libs.sample.core)
            runtimeOnly(libs.sample.extra)
            implementation(platform("fixture:bom:${bomVersion}"))
            testImplementation(enforcedPlatform("fixture:testbom:2"))
            implementation(group = "fixture", name = "mapped", version = "${major}.5")
            implementation("fixture:computed:" + calc())
            implementation("fixture:computed2:${compute()}")
        }''',
        "lib/gradle.lockfile": """fixture:core:1.6=runtimeClasspath
fixture:test:3=testCompileClasspath,integrationTestRuntimeClasspath
fixture:mixed:1=testRuntimeClasspath
fixture:mixed:1=runtimeClasspath
empty=testAnnotationProcessor
""",
        "other/build.gradle": """repositories { url "fixture:fake:2" }
            dependencies {
                implementation libs.sample.core
                implementation group: 'fixture',
                     name: 'map', version: bomVersion
                // implementation "fixture:ignored:0"
            }""",
    }
    issues = []
    rows = resolve_gradle_project(files, issues)
    assert versions(rows["lib/build.gradle.kts"]) == {
        ("fixture:extra", "2.0"), ("fixture:bom", "3.0"), ("fixture:testbom", "2"),
        ("fixture:mapped", "1.5")}
    assert all(r["version_kind"] == "declared_minimum" for r in rows["lib/build.gradle.kts"])
    assert versions(rows["other/build.gradle"]) == {("fixture:core", "1.4"), ("fixture:map", "3.0")}
    locks = {r["package"]: r for r in rows["lib/gradle.lockfile"]}
    assert locks["fixture:test"]["scope"] == "dev"
    assert "scope" not in locks["fixture:mixed"]
    assert locks["fixture:mixed"]["configurations"] == ["runtimeClasspath", "testRuntimeClasspath"]
    assert all(r["version_kind"] == "exact" for r in locks.values())
    assert issues == [{"ecosystem": "Maven", "path": "lib/build.gradle.kts",
                       "reason": "Unresolved Gradle dependency declaration"}]


def _pom(name, body="", version="1"):
    return f"<project><groupId>fixture</groupId><artifactId>{name}</artifactId><version>{version}</version>{body}</project>"


def _ref(name, version="", extra=""):
    return (f"<groupId>fixture</groupId><artifactId>{name}</artifactId>"
            + (f"<version>{version}</version>" if version else "") + extra)


def _dep(name, version="", extra=""):
    return f"<dependency>{_ref(name, version, extra)}</dependency>"


def _managed(*deps):
    return "<dependencyManagement><dependencies>" + "".join(deps) + "</dependencies></dependencyManagement>"


def _profile(name, body, activation=""):
    return f"<profile><id>{name}</id>{activation}{body}</profile>"


@pytest.mark.parametrize(("activation", "condition"), [
    ("", "profile:extra"),
    ("<activeByDefault>false</activeByDefault>", "profile:extra"),
    ("<activeByDefault> true </activeByDefault>", None),
    ("<property><name>enabled</name></property>", "profile:extra (property)"),
    ("<jdk>[17,)</jdk>", "profile:extra (jdk)"),
    ("<os><family>unix</family></os>", "profile:extra (os)"),
    ("<file><exists>flag</exists></file>", "profile:extra (file)"),
    ("<jdk>21</jdk><property><name>enabled</name></property>", "profile:extra (jdk, property)"),
    ("<unknown/>", "profile:extra (unknown)"),
])
def test_maven_profile_activation_for_declarations_and_pins(activation, condition):
    activation = f"<activation>{activation}</activation>" if activation else ""
    body = ("<properties><rev>2</rev></properties>"
            + _managed(_dep("lib", "${rev}"), _dep("pin", "3"))
            + "<dependencies>" + _dep("lib", extra="<scope>test</scope>") + "</dependencies>"
            + "<build><plugins><plugin><dependencies>" + _dep("tool", "4")
            + "</dependencies></plugin></plugins></build>")
    pom = _pom("app", "<profiles>" + _profile("extra", body, activation) + "</profiles>")
    pom = pom.replace("<project>", '<project xmlns="urn:example:pom">')
    rows = extract_maven_project_inventory({"pom.xml": pom})
    assert rows == extract_file_inventory("pom.xml", pom)
    assert versions(rows) == {("fixture:lib", "2"), ("fixture:pin", "3"), ("fixture:tool", "4")}
    assert all(r.get("conditional") == condition for r in rows)
    by_name = {r["package"]: r for r in rows}
    assert by_name["fixture:lib"]["scope"] == "dev"
    assert by_name["fixture:lib"]["version_source"] == "declared"
    assert by_name["fixture:pin"]["version_source"] == "managed"
    assert by_name["fixture:pin"]["indirect"] is True


def test_maven_profile_management_and_properties_do_not_replace_default_versions():
    base = ("<properties><rev>1</rev></properties>" + _managed(_dep("lib", "${rev}"), _dep("shared", "5"))
            + "<dependencies>" + _dep("lib") + _dep("always", "1") + "</dependencies>")
    optional = ("<properties><rev>2</rev></properties>" + _managed(_dep("lib", "${rev}"))
                + "<dependencies>" + _dep("always", "1") + _dep("shared") + "</dependencies>")
    pom = _pom("app", base + "<profiles>" + _profile("extra", optional) + "</profiles>")
    rows = extract_file_inventory("pom.xml", pom)
    assert {(r["package"], r["version"], r.get("conditional")) for r in rows} == {
        ("fixture:lib", "1", None), ("fixture:lib", "2", "profile:extra"),
        ("fixture:always", "1", None), ("fixture:shared", "5", "profile:extra")}
    assert all(r["version_source"] == "declared" for r in rows)


def test_maven_inherited_profiles_and_conditional_bom():
    platform = _pom("platform", _managed(_dep("api", "2"), _dep("unused", "9")))
    optional = (_managed(_dep("platform", "1", "<type>pom</type><scope>import</scope>"))
                + "<dependencies>" + _dep("api") + _dep("lib", "1") + "</dependencies>")
    parent = _pom("parent", "<profiles>" + _profile("extra", optional) + "</profiles>")
    child = _pom("child", "<parent>" + _ref("parent", "1") + "</parent><dependencies>"
                 + _dep("lib", "1") + "</dependencies>")
    issues = []
    rows = resolve_maven_project({"pom.xml": parent, "child/pom.xml": child}, issues,
                                 get_pom=lambda *gav: platform)
    assert not issues
    assert all(r["conditional"] == "profile:extra" for r in rows["pom.xml"])
    assert {(r["package"], r["version"], r.get("conditional")) for r in rows["child/pom.xml"]} == {
        ("fixture:api", "2", "profile:extra"), ("fixture:lib", "1", None)}


def test_maven_profile_pin_cannot_resolve_a_missing_default_version():
    base = "<dependencies>" + _dep("lib") + "</dependencies>"
    pom = _pom("app", base + "<profiles>" + _profile("extra", _managed(_dep("lib", "2"))) + "</profiles>")
    issues = []
    row, = extract_maven_project_inventory({"pom.xml": pom}, issues)
    assert (row["version"], row["conditional"]) == ("2", "profile:extra")
    assert [i["reason"] for i in issues] == ["Unresolved dependency version for fixture:lib"]


def _external_project():
    parent = _pom("parent", "<properties><lib.ver>2</lib.ver><bom.ver>1</bom.ver></properties>"
                  + _managed(_dep("managed", "${lib.ver}"),
                             _dep("bom", "${bom.ver}", "<scope>import</scope><type>pom</type>")))
    bom = _pom("bom", "<properties><api.ver>4</api.ver></properties>" + _managed(_dep("api", "${api.ver}")))
    child = _pom("app", "<parent>" + _ref("parent", "1", "<relativePath/>") + "</parent>"
                 "<properties><lib.ver>3</lib.ver></properties><dependencies>"
                 + _dep("managed") + _dep("api") + _dep("missing") + "</dependencies>")
    return child, {("fixture", "parent", "1"): parent, ("fixture", "bom", "1"): bom}


def test_external_pom_parent_and_bom_and_child_property_override():
    child, central = _external_project()
    calls, issues = [], []
    def fetch(*gav):
        calls.append(gav)
        return central[gav]
    rows = resolve_maven_project({"pom.xml": _pom("parent", version="2"), "a/pom.xml": child,
                                  "b/pom.xml": child}, issues, get_pom=fetch)
    assert versions(rows["a/pom.xml"]) == versions(rows["b/pom.xml"]) == {
        ("fixture:managed", "3"), ("fixture:api", "4")}
    assert all(r["version_kind"] == "exact" for r in rows["a/pom.xml"])
    assert calls == list(central)
    assert {i["path"] for i in issues} == {"a/pom.xml", "b/pom.xml"}


@pytest.mark.parametrize("failure", ["cycle", "depth", "offline"])
def test_maven_failed_model_keeps_independent_dependencies(failure, monkeypatch):
    monkeypatch.setattr("dkatchr.parsers.maven.BUILD_MODEL_MAX_DEPTH", 4)
    calls = []
    def fetch(group, artifact, version):
        calls.append(artifact)
        if failure == "offline":
            raise OSError
        parent = str(int(artifact) + 1) if failure == "depth" else artifact
        return _pom(artifact, "<parent>" + _ref(parent, "1") + "</parent>")
    app = _pom("app", "<parent>" + _ref("1", "1") + "</parent><dependencies>"
               + _dep("known", "2") + "</dependencies>")
    issues = []
    rows = resolve_maven_project({"pom.xml": app}, issues, get_pom=fetch)
    assert versions(rows["pom.xml"]) == {("fixture:known", "2")}
    assert issues and len(calls) <= 4


def test_maven_client_caches_only_successful_releases(tmp_path, monkeypatch):
    response = _pom("parent").encode()
    urls = []
    class Reply:
        status_code = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def iter_content(self, size):
            yield response
    def get(url, **kwargs):
        urls.append(url)
        assert kwargs["allow_redirects"] is False
        if len(urls) == 1:
            raise requests.Timeout
        return Reply()
    monkeypatch.setattr("dkatchr.clients.maven_pom.requests.get", get)
    client = MavenPomClient(tmp_path)
    assert client.get_pom("fixture.test", "parent", "1") is None
    assert client.get_pom("fixture.test", "parent", "1") == response
    assert MavenPomClient(tmp_path).get_pom("fixture.test", "parent", "1") == response
    assert client.get_pom("..", "parent", "1") is None
    assert client.get_pom("fixture", "parent", "1-SNAPSHOT") is None
    assert urls == ["https://repo1.maven.org/maven2/fixture/test/parent/1/parent-1.pom"] * 2


def _project(*items):
    return "<Project><ItemGroup>" + "".join(items) + "</ItemGroup></Project>"


def test_nuget_central_imports_properties_targets_and_overrides():
    files = {
        "Directory.Build.props": "<Project><PropertyGroup><Major>2</Major></PropertyGroup></Project>",
        "Directory.Build.targets": "<Project><PropertyGroup><Point>$(major).1</Point></PropertyGroup></Project>",
        "eng/base.props": _project('<PackageVersion Include="Fixture.Lib" Version="1"/>',
                                   '<PackageVersion Include="Fixture.Other" Version="$(Point)"/>'),
        "Directory.Packages.props": '<Project><Import Project="eng/base.props"/></Project>',
        "app/Directory.Packages.props": '''<Project>
          <Import Project="../Directory.Packages.props"/>
          <ItemGroup><PackageVersion Update="Fixture.Lib" Version="1.5"/></ItemGroup></Project>''',
        "app/lib.csproj": _project('<PackageReference Include="fixture.lib"/>',
                                   '<PackageReference Include="Fixture.Other"><VersionOverride>3</VersionOverride></PackageReference>',
                                   '<PackageReference Include="Fixture.Bad" Version="$(compute())"/>'),
        "other/lib.fsproj": _project('<PackageReference Include="Fixture.Other"/>'),
    }
    issues = []
    rows = resolve_nuget_project(files, issues)
    assert versions(rows["app/lib.csproj"]) == {("fixture.lib", "1.5"), ("Fixture.Other", "3")}
    assert versions(rows["other/lib.fsproj"]) == {("Fixture.Other", "2.1")}
    assert [i["path"] for i in issues] == ["app/lib.csproj"]
    assert all(r["version_kind"] == "declared_minimum" for deps in rows.values() for r in deps)


def test_assets_before_lock_before_declarations_per_project():
    project = _project('<PackageReference Include="Fixture.Lib" Version="1"/>')
    lock = json.dumps({"dependencies": {"tfm": {"Fixture.Lib": {"resolved": "2"}}}})
    assets = json.dumps({"targets": {"tfm": {"Fixture.Lib/3": {"dependencies": {"Leaf": "4"}},
                                             "Leaf/4": {}, "Sibling/1": {}}},
                         "libraries": {"Fixture.Lib/3": {"type": "package"}, "Leaf/4": {"type": "package"},
                                       "Sibling/1": {"type": "project"}}})
    files = {"one/x.csproj": project, "one/packages.lock.json": lock, "one/obj/project.assets.json": assets,
             "two/x.fsproj": project, "two/packages.lock.json": lock, "three/x.vbproj": project}
    rows = resolve_nuget_project(files)
    assert set(rows) == {"one/obj/project.assets.json", "two/packages.lock.json", "three/x.vbproj"}
    graph = rows["one/obj/project.assets.json"]
    assert versions(graph) == {("Fixture.Lib", "3"), ("Leaf", "4")}
    assert graph[0]["depends_on"] == ["Leaf"]
    assert all(r["version_kind"] == "exact" for r in graph + rows["two/packages.lock.json"])
    files["one/obj/project.assets.json"] = "broken"
    issues = []
    assert "one/packages.lock.json" in resolve_nuget_project(files, issues)
    assert issues[0]["path"] == "one/obj/project.assets.json"


def test_go_workspace_selection_replacements_excludes_and_retractions():
    files = {
        "go.work": """use (
            ./app
            ./module
        )
        replace fixture.invalid/old => fixture.invalid/fork v1.3.0
        replace fixture.invalid/local => ./lib
        """,
        "app/go.mod": """module fixture.invalid/app
        require (
            fixture.invalid/old v1.0.0 // indirect
            fixture.invalid/local v1.1.0
            fixture.invalid/shared v1.0.0
            fixture.invalid/member v2.0.0
            fixture.invalid/gone v1.0.0
        )
        exclude fixture.invalid/gone v1.0.0
        replace fixture.invalid/old v1.0.0 => ./ignored
        """,
        "app/go.sum": """fixture.invalid/stale v1.0.0 h1:old
fixture.invalid/fork v1.3.0 h1:fixture
fixture.invalid/shared v1.2.0/go.mod h1:mod""",
        "module/go.mod": "module fixture.invalid/member\nrequire fixture.invalid/shared v1.2.0",
        "fork/go.mod": "module fixture.invalid/fork\nretract [v1.2.0, v1.4.0]",
        "outside/go.mod": "require fixture.invalid/local v2.0.0\nreplace fixture.invalid/local => ../other",
    }
    issues = []
    rows = resolve_go_project(files, issues)
    app = {r["package"]: r for r in rows["app/go.mod"]}
    # No go directive: an unpruned graph, so a go.sum-only module is reported as inferred.
    assert (app.pop("fixture.invalid/stale")["version_kind"]) == "inferred"
    assert set(app) == {"fixture.invalid/fork", "fixture.invalid/local", "fixture.invalid/shared", "fixture.invalid/member"}
    fork = app["fixture.invalid/fork"]
    assert (fork["version"], fork["indirect"], fork["retracted"], fork["checksum_confirmed"]) == ("v1.3.0", True, True, True)
    assert fork["replaces"] == "fixture.invalid/old"
    assert fork["origin_path"] == "fixture.invalid/fork"
    assert app["fixture.invalid/local"]["origin_path"] == "lib"
    assert app["fixture.invalid/local"]["origin"] == "path"
    assert app["fixture.invalid/member"]["origin"] == "workspace"
    assert app["fixture.invalid/shared"]["version"] == "v1.2.0"
    assert "checksum_confirmed" not in app["fixture.invalid/shared"]
    assert rows["outside/go.mod"][0]["origin_path"] == "other"
    assert issues == [{"path": "app/go.mod", "ecosystem": "Go", "reason": "Required module version is excluded"}]
    assert extract_file_inventory("go.sum", files["app/go.sum"]) == []


def test_scanner_project_discovery_and_cache_round_trip(tmp_path):
    child, central = _external_project()
    class Central:
        def get_pom(self, *gav):
            return central[gav]
    class Github:
        files = {"pom.xml": child, "build.gradle": 'dependencies { implementation "fixture:jar:$v" }',
                 "gradle.properties": "v=4", "go.mod": "require fixture.invalid/go v1.2.3 // indirect",
                 "go.sum": "fixture.invalid/go v1.2.3 h1:fixture",
                 "lib/f.csproj": _project('<PackageReference Include="Fixture"/>'),
                 "versions.props": _project('<PackageVersion Include="Fixture" Version="5"/>'),
                 "Directory.Packages.props": '<Project><Import Project="versions.props"/></Project>'}
        def get_branch_sha(self, *args):
            return "abc"
        def get_repo_tree(self, *args):
            return [{"type": "blob", "path": p} for p in self.files]
        def fetch_file(self, owner, name, path, ref):
            assert ref == "abc"
            return self.files[path]
    cache = InventoryCache(str(tmp_path))
    scanner = Scanner(Github(), cache, {}, maven_pom_client=Central())
    repo = {"full_name": "fixture/project", "name": "project", "owner": {"login": "fixture"}, "default_branch": "main"}
    progress = []
    cold = scanner.scan_repo(repo, "", False, progress.append)
    assert versions(cold["inventory"]) == {("fixture:api", "4"), ("fixture:managed", "3"),
                                          ("fixture:jar", "4"), ("fixture.invalid/go", "v1.2.3"), ("Fixture", "5")}
    assert {row["package"]: row["version_kind"] for row in cold["inventory"]} == {
        "fixture:api": "exact", "fixture:managed": "exact", "fixture:jar": "declared_minimum",
        "fixture.invalid/go": "declared_minimum", "Fixture": "declared_minimum"}
    assert any(p["phase"] == "resolving_maven_pom" for p in progress)
    assert {(issue["path"], issue["reason"]) for issue in cold["unresolved_projects"]} == {
        ("build.gradle", "no_resolved_version"), ("go.mod", "no_resolved_version"),
        ("lib/f.csproj", "no_resolved_version"), ("pom.xml", "Unresolved dependency version for fixture:missing")}
    assert not scanner.scan_repo(repo, "", False)["from_cache"]
    assert cache.read_entry("fixture", "project")["unresolved_projects"] == cold["unresolved_projects"]

    # Once all the declarations have pins, a stable POM diagnostic can be replayed.
    Github.files["gradle.lockfile"] = "fixture:jar:4=runtimeClasspath"
    Github.files["go.mod"] += "\nreplace fixture.invalid/go => fixture.invalid/fork v1.2.3"
    Github.files["versions.props"] = _project('<PackageVersion Include="Fixture" Version="[5]"/>')
    cold = scanner.scan_repo(repo, "", False)
    assert cold["unresolved_projects"] == [{"path": "pom.xml", "ecosystem": "Maven",
                                            "reason": "Unresolved dependency version for fixture:missing"}]
    cache.update_index(repo["full_name"], "abc")
    warm = scanner.scan_repo(repo, "", False)
    assert warm["from_cache"] and warm["inventory"] == cold["inventory"]
    assert warm["unresolved_projects"] == cold["unresolved_projects"]


def test_conditional_and_computed_nuget_values_stay_unknown():
    props = """<Project><PropertyGroup>
        <Minor Condition="custom">7</Minor>
        <Major>2</Major>
      </PropertyGroup></Project>"""
    files = {
        "shared.props": props,
        "Directory.Build.props": """<Project><Import Project="shared.props" Condition="Exists('shared.props')"/></Project>""",
        "x.csproj": _project('<PackageReference Include="Unknown" Version="1.$(Minor)"/>',
                             '<PackageReference Include="Defined" Version="[$(Major)]"/>',
                             '<PackageReference Update="Defined" PrivateAssets="all"/>'),
    }
    issues = []
    rows = resolve_nuget_project(files, issues)["x.csproj"]
    assert versions(rows) == {("Defined", "2")}
    assert rows[0]["version_kind"] == "exact"
    assert issues[0]["reason"] == "Unresolved PackageReference version for Unknown"


def test_assets_edges_are_per_version_and_project_identity():
    data = {"project": {"restore": {"projectPath": "C:\\checkout\\src\\one.csproj"}},
            "targets": {"tfma": {"Fixture/1": {"type": "package", "dependencies": {"First": "1"}}},
                        "tfmb": {"Fixture/2": {"type": "package", "dependencies": {"Second": "2"}}}}}
    files = {"src/one.csproj": _project('<PackageReference Include="Fixture" Version="0"/>'),
             "src/two.csproj": _project('<PackageReference Include="Fixture" Version="3"/>'),
             "out/project.assets.json": json.dumps(data)}
    rows = resolve_nuget_project(files)
    assert "src/one.csproj" not in rows
    assert versions(rows["src/two.csproj"]) == {("Fixture", "3")}
    assert [row["depends_on"] for row in rows["out/project.assets.json"]] == [["First"], ["Second"]]


def test_child_can_override_version_of_external_parent_import():
    child, central = _external_project()
    child = child.replace("<lib.ver>3", "<bom.ver>2</bom.ver><lib.ver>3")
    central["fixture", "bom", "2"] = _pom("bom", _managed(_dep("api", "6")), version="2")
    rows = resolve_maven_project({"pom.xml": child}, get_pom=lambda *gav: central[gav])
    assert ("fixture:api", "6") in versions(rows["pom.xml"])


def test_partial_inventory_retries_failed_external_lookup(tmp_path, monkeypatch):
    child, central = _external_project()
    class Central:
        calls = 0
        def get_pom(self, *gav):
            self.calls += 1
            return None if self.calls == 1 else central[gav]
    class Github:
        def get_branch_sha(self, *args):
            return "abc"
        def get_repo_tree(self, *args):
            return [{"type": "blob", "path": "pom.xml"}]
        def fetch_file(self, *args):
            return child
    now = [100]
    monkeypatch.setattr("dkatchr.storage.inventory_cache.time.time", lambda: now[0])
    monkeypatch.setattr("dkatchr.storage.inventory_cache.BUILD_LOOKUP_RETRY_TTL", 60)
    cache = InventoryCache(str(tmp_path))
    scanner = Scanner(Github(), cache, {}, maven_pom_client=Central())
    repo = {"full_name": "fixture/retry", "name": "retry", "owner": {"login": "fixture"}, "default_branch": "main"}
    first = scanner.scan_repo(repo, "", False)
    assert any(i["reason"] == "Parent POM unavailable" for i in first["unresolved_projects"])
    cache.update_index(repo["full_name"], "abc")
    assert scanner.scan_repo(repo, "", False)["from_cache"]
    now[0] += 61
    recovered = scanner.scan_repo(repo, "", False)
    assert not recovered["from_cache"]
    assert versions(recovered["inventory"]) == {("fixture:api", "4"), ("fixture:managed", "3")}


def test_go_replacement_matching_and_gradle_lock_configuration_isolation():
    files = {"go.mod": """require (
        fixture.invalid/mod v1.2.0
        fixture.invalid/other v1.2.0
    )
    replace (
        fixture.invalid/mod v1.1.0 => ../wrong
        fixture.invalid/other v1.2.0 => fixture.invalid/fork v1.0.0
    )"""}
    rows = resolve_go_project(files)["go.mod"]
    assert versions(rows) == {("fixture.invalid/mod", "v1.2.0"), ("fixture.invalid/fork", "v1.0.0")}
    assert rows[1]["version_kind"] == "exact"
    assert rows[1]["version_source"] == "resolved"
    rows = resolve_gradle_project({"gradle.lockfile": "fixture:mod:2=testRuntimeClasspath",
                                   "build.gradle": '''dependencies {
                                       implementation 'fixture:mod:1'
                                       testImplementation 'fixture:mod:1'
                                   }'''})
    assert versions(rows["build.gradle"]) == {("fixture:mod", "1")}
    assert "scope" not in rows["build.gradle"][0]
    assert rows["gradle.lockfile"][0]["scope"] == "dev"


def test_gradle_map_literals_and_non_test_configuration():
    rows = extract_file_inventory("build.gradle.kts", '''dependencies {
        implementation(mapOf("name" to "one", "group" to "fixture", "version" to "1"))
    }''')
    assert versions(rows) == {("fixture:one", "1")}
    rows = extract_file_inventory("build.gradle", """dependencies {
        implementation([name: 'two', group: 'fixture', version: '2'])
    }""")
    assert versions(rows) == {("fixture:two", "2")}
    assert "scope" not in extract_file_inventory("gradle.lockfile", "fixture:lib:2=testament")[0]


def test_nearest_central_props_can_import_parent_explicitly():
    rows = resolve_nuget_project({
        "Directory.Packages.props": _project('<PackageVersion Include="Fixture" Version="4"/>'),
        "src/Directory.Packages.props": """<Project>
          <Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Packages.props', '$(MSBuildThisFileDirectory)..'))"/>
          </Project>""",
        "src/mod/project.csproj": _project('<PackageReference Include="Fixture"/>'),
    })
    assert versions(rows["src/mod/project.csproj"]) == {("Fixture", "4")}


def test_shadowed_gradle_property_and_incomplete_nuget_lock():
    issues = []
    rows = resolve_gradle_project({
        "gradle.properties": "libVersion=1",
        "build.gradle": '''def libVersion = compute()
            dependencies { implementation "fixture:lib:$libVersion" }''',
    }, issues)
    assert rows["build.gradle"] == [] and issues[0]["path"] == "build.gradle"
    files = {"packages.lock.json": '{"dependencies":{"tfm":{"Fixture":{"type":"Direct"}}}}',
             "app.csproj": _project('<PackageReference Include="Fixture" Version="1"/>')}
    rows = resolve_nuget_project(files, issues)
    assert versions(rows["app.csproj"]) == {("Fixture", "1")}
    assert issues[-1]["path"] == "packages.lock.json"


def test_malformed_go_replacement_preserves_independent_modules():
    from dkatchr.parsers._diagnostics import collect_issues

    text = ("module fixture.invalid/app\nrequire fixture.invalid/first v1.0.0\n"
            "require fixture.invalid/second v2.0.0\nreplace fixture.invalid/first bad-directive")
    with collect_issues() as issues:
        rows = extract_file_inventory("go.mod", text)
    assert issues.malformed
    assert versions(rows) == {("fixture.invalid/second", "v2.0.0")}


def test_maven_nested_declaration_keeps_constraint_and_uses_management():
    body = (_managed(_dep("plugin-lib", "[1,2)"), _dep("unused", "3"))
            + "<build><plugins><plugin><dependencies>" + _dep("plugin-lib")
            + "</dependencies></plugin></plugins></build>")
    rows = {r["package"]: r for r in extract_file_inventory("pom.xml", _pom("app", body))}
    row = rows["fixture:plugin-lib"]
    assert (row["package"], row["version"], row["requirement"], row["version_kind"]) == (
        "fixture:plugin-lib", "1", "[1,2)", "declared_minimum")
    # An own management pin nothing declares may still be pulled in transitively: reported as inferred.
    assert (rows["fixture:unused"]["version"], rows["fixture:unused"]["version_kind"]) == ("3", "inferred")


@pytest.mark.parametrize(("directive", "kind"), [
    ("go 1.17", "exact"), ("go 1.24.2", "exact"), ("go 1.21rc1", "exact"),
    ("go 1.16", "declared_minimum"), ("", "declared_minimum"),
    ("go 1.16\ntoolchain go1.23.1", "declared_minimum"),
    ("go 1.17.invalid", "declared_minimum"), ("go 1.16\ngo 1.24", "declared_minimum"),
])
def test_go_module_graph_precision_comes_from_module_directive(directive, kind):
    text = f"""module fixture.invalid/app
{directive}
require (
    fixture.invalid/core v1.2.0
    fixture.invalid/extra v0.9.0 // indirect
)"""
    files = {"go.mod": text, "go.sum": """fixture.invalid/core v1.2.0 h1:current
fixture.invalid/core v1.1.0 h1:stale
fixture.invalid/past v2.0.0 h1:unused"""}
    a, b, *rest = resolve_go_project(files)["go.mod"]
    # Before graph pruning go.sum covers modules go.mod omits; they are reported as inferred.
    assert [(r["package"], r["version"], r["version_kind"]) for r in rest] == (
        [] if kind == "exact" else [("fixture.invalid/past", "v2.0.0", "inferred")])
    assert versions([a, b]) == {("fixture.invalid/core", "v1.2.0"), ("fixture.invalid/extra", "v0.9.0")}
    assert {a["version_kind"], b["version_kind"]} == {kind}
    assert {a["version_source"], b["version_source"]} == {"resolved" if kind == "exact" else "declared"}
    assert a["direct"] and a["checksum_confirmed"]
    assert b["indirect"] and "checksum_confirmed" not in b


def test_legacy_go_replacement_pins_the_same_module_version():
    row, = extract_file_inventory("go.mod", """module fixture.invalid/app
go 1.16
require fixture.invalid/dep v1.2.0
replace fixture.invalid/dep => fixture.invalid/dep v1.2.0""")
    assert (row["version"], row["version_kind"], row["version_source"]) == ("v1.2.0", "exact", "resolved")


def test_go_sum_supplies_inferred_modules_before_graph_pruning():
    from dkatchr.parsers.go import resolve_go_project
    files = {
        "svc/go.mod": "module example.com/svc\n\ngo 1.14\n\nrequire example.com/direct v1.2.0\n",
        "svc/go.sum": "\n".join([
            "example.com/direct v1.2.0 h1:a=",
            "example.com/direct v1.2.0/go.mod h1:b=",
            "example.com/deep v1.0.0 h1:c=",
            "example.com/deep v1.3.0 h1:d=",
            "example.com/modonly v2.0.0/go.mod h1:e=",
        ]),
        "new/go.mod": "module example.com/new\n\ngo 1.21\n\nrequire example.com/direct v1.2.0\n",
        "new/go.sum": "example.com/direct v1.2.0 h1:a=\nexample.com/deep v1.3.0 h1:d=\n",
    }
    out = resolve_go_project(files)
    old = {(r["package"], r["version"], r["version_kind"]) for r in out["svc/go.mod"]}
    assert ("example.com/deep", "v1.3.0", "inferred") in old
    assert not any(p == "example.com/deep" and v == "v1.0.0" for p, v, _ in old)
    assert not any(p == "example.com/modonly" for p, _, _ in old)  # go.mod-only checksum: not built
    assert [r["package"] for r in out["new/go.mod"]] == ["example.com/direct"]  # pruned graph: go.mod is complete


def test_maven_imported_bom_entries_are_not_reported():
    body = _managed('<dependency><groupId>fixture</groupId><artifactId>platform</artifactId><version>1</version>'
                    '<type>pom</type><scope>import</scope></dependency>') + "<dependencies>" + _dep("lib", "2") + "</dependencies>"
    assert [r["package"] for r in extract_file_inventory("pom.xml", _pom("app", body))] == ["fixture:lib"]
