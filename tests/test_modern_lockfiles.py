"""Synthetic package graphs for each supported modern lockfile."""

import json
from pathlib import Path

import pytest

from dkatchr.core.inventory import dedupe_inventory, extract_file_inventory
from dkatchr.parsers import EXACT_MANIFESTS, SUFFIX_MANIFESTS, manifest_handler


def by_name(path, text):
    rows = extract_file_inventory(path, text)
    assert all(r["version_kind"] == "exact" and r["version_source"] == "lockfile" for r in rows)
    return {r["package"]: r for r in rows}


def test_uv_registry_local_git_and_dev_closure():
    rows = by_name("uv.lock", """
version = 1
[[package]]
name = "example-root"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{name = "shared"}]
[package.dev-dependencies]
lint = [{name = "checker"}]
[[package]]
name = "checker"
version = "2.0"
source = { git = "https://example.invalid/checker#rev" }
dependencies = [{name = "helper"}, {name = "shared"}]
[[package]]
name = "helper"
version = "1.1"
source = { registry = "https://index.invalid/simple" }
[[package]]
name = "shared"
version = "1.0"
source = { registry = "https://index.invalid/simple" }
""")
    assert rows["example-root"]["origin"] == "path"
    assert rows["example-root"]["depends_on"] == ["checker", "shared"]
    assert rows["checker"]["origin"] == "git"
    assert rows["checker"]["resolved_url"] == "https://example.invalid/checker#rev"
    assert rows["helper"]["resolved_url"] == "https://index.invalid/simple"
    assert rows["helper"]["scope"] == rows["checker"]["scope"] == "dev"
    assert "scope" not in rows["shared"]


def test_pdm_pep508_edges_and_dev_artifact():
    rows = by_name("pdm.lock", """
[[package]]
name = "example"
version = "1.0"
dependencies = ["child[extra]>=1.0; python_version >= '3.10'"]
[[package]]
name = "child"
version = "1.4"
files = [{url = "https://artifacts.invalid/child.whl", hash = "sha256:abc"}]
groups = ["dev"]
""")
    assert rows["example"]["depends_on"] == ["child"]
    assert rows["child"]["scope"] == "dev"
    assert rows["child"]["resolved_url"] == "https://artifacts.invalid/child.whl"


@pytest.mark.parametrize("path", ["pylock.toml", "pylock.ci.toml"])
def test_pep751_optional_edges_and_sources(path):
    rows = by_name(path, """
lock-version = "1.0"
[[packages]]
name = "alpha"
version = "1.3"
index = "https://index.invalid/simple"
dependencies = [{name = "beta", version = "2.0"}]
[[packages]]
name = "beta"
version = "2.0"
archive = {url = "https://files.invalid/beta.zip"}
marker = "'dev' in dependency_groups"
""")
    assert rows["alpha"]["depends_on"] == ["beta"]
    assert rows["alpha"]["resolved_url"] == "https://index.invalid/simple"
    assert rows["beta"]["origin"] == "url" and rows["beta"]["scope"] == "dev"
    assert "depends_on" not in rows["beta"]


@pytest.mark.parametrize("lock_version", [1, 2, 3])
def test_shrinkwrap_reuses_npm_lock_shapes(lock_version):
    child = {"version": "2.0.0", "dev": True, "resolved": "https://packages.invalid/child.tgz"}
    if lock_version == 1:
        doc = {"dependencies": {"parent": {"version": "1.1.0", "requires": {"child": "^2"},
                                          "dependencies": {"child": child}}}}
    else:
        doc = {"packages": {"node_modules/parent": {"version": "1.1.0", "dependencies": {"child": "^2"}},
                            "node_modules/parent/node_modules/child": child}}
    rows = by_name("npm-shrinkwrap.json", json.dumps(dict(doc, lockfileVersion=lock_version)))
    assert rows["parent"]["depends_on"] == ["child"]
    assert rows["child"]["scope"] == "dev" and rows["child"]["resolved_url"] == child["resolved"]


def test_bun_jsonc_scopes_nested_locator_and_url():
    rows = by_name("bun.lock", """
{
  // Workspace root
  "lockfileVersion": 1,
  "workspaces": {"": {"dependencies": {"shared": "*"}, "devDependencies": {"@demo/tool": "^1"}}},
  "packages": {
    "@demo/tool": ["@demo/tool@1.2.3", "", {"dependencies": {"child": "*", "shared": "*"}}, "hash"],
    "@demo/tool/child": ["child@2.3.4", "https://repo.invalid//child,].tgz", {}, "hash",],
    /* installed by both roots */
    "shared": ["shared@1.0.0", "", {}, "hash"],
  },
}
""")
    assert rows["@demo/tool"]["depends_on"] == ["child", "shared"]
    assert rows["child"]["version"] == "2.3.4" and rows["child"]["scope"] == "dev"
    assert rows["child"]["resolved_url"] == "https://repo.invalid//child,].tgz"
    assert "scope" not in rows["shared"]


def test_berry_resolution_precedes_version_and_no_blank_lines():
    rows = by_name("yarn.lock", """
__metadata:
  version: 8
"@demo/root@npm:^1, @demo/root@npm:^1.0":
  resolution: "@demo/root@npm:1.0.1"
  dependencies:
    child: "npm:^2"
  version: 1.0.1
"child@https://packages.invalid/child.tgz":
  resolution: "child@https://packages.invalid/child.tgz"
  version: 2.0.0
""")
    assert rows["@demo/root"]["depends_on"] == ["child"]
    assert rows["child"]["resolved_url"] == "https://packages.invalid/child.tgz"


def test_pnpm_v9_snapshot_with_peers_and_recorded_tarball():
    rows = by_name("pnpm-lock.yaml", """
lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      '@demo/root': {specifier: ^1, version: 1.2.3}
packages:
  '@demo/root@1.2.3':
    resolution: {tarball: 'https://packages.invalid/root.tgz'}
  child@2.0.0: {}
snapshots:
  '@demo/root@1.2.3(child@2.0.0)':
    optionalDependencies: {child: 2.0.0}
  child@2.0.0: {}
""")
    assert rows["@demo/root"]["depends_on"] == ["child"]
    assert rows["@demo/root"]["resolved_url"] == "https://packages.invalid/root.tgz"
    assert rows["child"]["depends_on"] == []
    assert rows["child"]["scope"] == rows["@demo/root"]["scope"] == "dev"


def test_unlocked_cargo_alias_target_scopes_and_implicit_caret():
    rows = {r["package"]: r for r in extract_file_inventory("Cargo.toml", """
[dependencies]
alias = {package = "actual", version = "1.2.3"}
[target.'cfg(unix)'.dev-dependencies]
checker = {version = ">=2.0, <3", path = "../checker"}
[build-dependencies]
builder = "=0.1.2"
""")}
    assert rows["actual"]["requirement"] == "1.2.3" and rows["actual"]["version_kind"] == "declared_minimum"
    assert rows["checker"]["scope"] == "dev" and rows["checker"]["origin"] == "path"
    assert rows["checker"]["version"] == "2.0" and rows["checker"]["requirement"] == ">=2.0, <3"
    assert rows["builder"]["version_kind"] == "exact"


@pytest.mark.parametrize(("path", "content", "raw"), [
    ("requirements.in", "example[feature]>=1.0, <2; python_version > '3.10'", ">=1.0, <2"),
    ("package.json", '{"dependencies":{"example":"^1.0.0 || ^2.0.0"}}', "^1.0.0 || ^2.0.0"),
    ("composer.json", '{"require":{"demo/example":"~1.0"}}', "~1.0"),
    ("Gemfile", 'gem "example", ">= 1.0", "< 2"', ">= 1.0, < 2"),
    ("pyproject.toml", '[tool.poetry.dependencies]\nexample = "^1.0"', "^1.0"),
    ("sample.csproj", '<Project><PackageReference Include="example" Version="[1.0,2.0)"/></Project>', "[1.0,2.0)"),
    ("pom.xml", "<project><dependency><groupId>x</groupId><artifactId>example</artifactId>"
                "<version>[1.0,2.0)</version></dependency></project>", "[1.0,2.0)"),
])
def test_declared_requirements(path, content, raw):
    row, = extract_file_inventory(path, content)
    assert row["version_source"] == "declared" and row["version_kind"] == "declared_minimum"
    assert row["requirement"] == raw


def test_lockfile_dedupe_preserves_constraint_provenance_and_edges():
    declared = extract_file_inventory("requirements.txt", "example>=1.2")
    locked = extract_file_inventory("pylock.toml", """
[[packages]]
name = "example"
version = "1.2"
dependencies = [{name="child"}]
index = "https://index.invalid/simple"
""")
    row, = dedupe_inventory(locked + declared)
    assert (row["version_kind"], row["version_source"], row["requirement"]) == ("exact", "lockfile", ">=1.2")
    assert row["file"] == "requirements.txt" and row["depends_on"] == ["child"]
    assert row["resolved_url"] == "https://index.invalid/simple"


def test_version_kind_on_each_registered_parser():
    project_ref = '<Project><PackageReference Include="sample" Version="[1.0]"/></Project>'
    package_table = '[[package]]\nname="sample"\nversion="1.0"\n'
    fixtures = {
        "package.json": '{"dependencies":{"sample":"1.0.0"}}',
        "package-lock.json": '{"dependencies":{"sample":{"version":"1.0.0"}}}',
        "npm-shrinkwrap.json": '{"dependencies":{"sample":{"version":"1.0.0"}}}',
        "bun.lock": '{"packages":{"sample":["sample@1.0.0","",{}]}}',
        "yarn.lock": 'sample@^1.0:\n  version "1.0.0"',
        "pnpm-lock.yaml": 'lockfileVersion: 9.0\npackages:\n  sample@1.0.0: {}',
        "requirements.txt": "sample==1.0",
        "setup.py": 'setup(install_requires=["sample==1.0"])',
        "setup.cfg": "[options]\ninstall_requires=sample==1.0",
        "pyproject.toml": '[project]\ndependencies=["sample==1.0"]',
        "Pipfile.lock": '{"default":{"sample":{"version":"==1.0"}}}',
        "poetry.lock": package_table,
        "pdm.lock": package_table,
        "uv.lock": package_table + 'source={registry="https://index.invalid/"}',
        "pylock.toml": '[[packages]]\nname="sample"\nversion="1.0"',
        "Cargo.toml": '[dependencies]\nsample="=1.0.0"',
        "Cargo.lock": package_table,
        "Gemfile": 'gem "sample", "1.0.0"',
        "Gemfile.lock": "GEM\n  specs:\n    sample (1.0.0)",
        "go.mod": "require example.invalid/sample v1.0.0",
        "go.sum": "example.invalid/sample v1.0.0 h1:synthetic",
        "pom.xml": "<project><dependency><groupId>x</groupId><artifactId>sample</artifactId>"
                   "<version>1.0</version></dependency></project>",
        "build.gradle": 'dependencies { implementation "x:sample:1.0" }',
        "build.gradle.kts": 'dependencies { implementation("x:sample:1.0") }',
        "project.assets.json": '{"libraries":{"sample/1.0":{"type":"package"}}}',
        "gradle.lockfile": "x:sample:1.0=runtime",
        "packages.config": '<packages><package id="sample" version="1.0"/></packages>',
        "packages.lock.json": '{"dependencies":{"net":{"sample":{"resolved":"1.0"}}}}',
        "sample.csproj": project_ref, "sample.vbproj": project_ref, "sample.fsproj": project_ref,
        "sample.deps.json": '{"libraries":{"sample/1.0":{"type":"package"}}}',
        "composer.json": '{"require":{"example/sample":"1.0.0"}}',
        "composer.lock": '{"packages":[{"name":"example/sample","version":"1.0.0"}]}',
    }
    additional = Path(__file__).parent / "fixtures" / "ecosystems"
    for path in sorted(additional.rglob("*")):
        if path.is_file() and path.name in EXACT_MANIFESTS:
            fixtures[path.name] = path.read_text()
    assert set(fixtures) == (set(EXACT_MANIFESTS) - {"bun.lockb"}) | {
        "sample" + suffix for suffix, _, _ in SUFFIX_MANIFESTS}
    for name, content in fixtures.items():
        rows = manifest_handler(name)[1](content)
        if name == "go.sum":
            assert rows == []  # a checksum alone cannot select a module
            continue
        expected = "declared_minimum" if name in ("vcpkg.json", "go.mod", "build.gradle", "build.gradle.kts") else "exact"
        assert rows and all(row["version_kind"] == expected for row in rows), name


def test_runtime_sources_and_image_expansion_have_precision():
    from dkatchr.core.runtime_inventory import expand_image_runtimes
    from dkatchr.parsers.runtime import extract_runtime_inventory

    row, = extract_runtime_inventory(".python-version", "3.11")
    assert row["version_kind"] == "declared_minimum" and row["requirement"] == "3.11"
    row, = extract_runtime_inventory(".python-version", "3.11.1")
    assert row["version_kind"] == "exact"
    images = extract_runtime_inventory("Dockerfile", "FROM python:3.11-alpine3.20")
    assert all(r["version_kind"] for r in images)
    expanded = expand_image_runtimes(images)
    assert {r["version_kind"] for r in expanded} == {"declared_minimum", "inferred"}


def test_npm_hosted_git_repo_url_is_git_but_tarball_is_url():
    from dkatchr.parsers.npm import _declared_spec_origin
    assert _declared_spec_origin("https://github.com/orbit/orbit-lib#v1") == "git"
    assert _declared_spec_origin("https://github.com/orbit/orbit-lib") == "git"
    assert _declared_spec_origin("https://gitlab.com/orbit/orbit-lib#" + "a" * 40) == "git"
    assert _declared_spec_origin("https://bitbucket.org/orbit/orbit-lib.git#main") == "git"
    assert _declared_spec_origin("https://github.com/orbit/orbit-lib/archive/refs/tags/v1.tar.gz") == "url"
    assert _declared_spec_origin("https://example.org/orbit-1.0.0.tgz") == "url"
