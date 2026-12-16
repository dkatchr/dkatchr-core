"""Public parser contracts exercised with synthetic package-manager output."""

from pathlib import Path

import pytest

from dkatchr.core.inventory import dedupe_inventory, extract_file_inventory
from dkatchr.parsers._diagnostics import collect_issues


FIXTURES = Path(__file__).parent / "fixtures" / "ecosystems"


def read_rows(path):
    with collect_issues() as issues:
        rows = extract_file_inventory(path, (FIXTURES / path).read_text())
    assert not issues.malformed and not issues.missing
    assert all(r["version_source"] == "lockfile" and r["version_kind"] == "exact" for r in rows)
    return {r["package"]: r for r in dedupe_inventory(rows)}


@pytest.mark.parametrize("schema", [1, 2, 3])
def test_swift_pins_use_git_coordinates(schema):
    rows = read_rows(f"swift{schema}/Package.resolved")
    row = rows.pop("git.example.invalid/synthetic/OrbitKit")
    assert row["version"] == "1.2.0" and row["origin"] == "git"
    assert "depends_on" not in row and "direct" not in row
    assert set(rows) == (set() if schema == 1 else {"git.example.invalid/synthetic/Leaf"})


def test_pods_merge_subspec_edges_and_mark_roots():
    rows = read_rows("pods/Podfile.lock")
    assert rows["OrbitKit"]["depends_on"] == ["OrbitLeaf"] and rows["OrbitKit"]["direct"]
    assert rows["OrbitLeaf"]["version"] == "1.10" and "direct" not in rows["OrbitLeaf"]
    assert rows["OrbitLocal"]["origin"] == "path" and rows["OrbitLocal"]["direct"]


def test_pub_scope_and_hosted_identity():
    rows = read_rows("dart/pubspec.lock")
    assert rows["orbit_core"]["direct"] and rows["orbit_core"]["origin"] == "registry"
    assert rows["orbit_leaf"]["indirect"] and "scope" not in rows["orbit_leaf"]
    assert rows["orbit_test"]["scope"] == "dev" and rows["orbit_test"]["origin"] == "url"
    assert rows["orbit_sdk"]["origin"] == "sdk"


@pytest.mark.parametrize("major", [1, 2])
def test_conan_graph_and_recipe_lists(major):
    rows = read_rows(f"conan{major}/conan.lock")
    assert set(rows) == {"orbit", "orbit-leaf", "orbit-helper", "orbit-tool"}
    assert rows["orbit-leaf"]["origin"] != "registry"
    assert rows["orbit-tool"]["scope"] == rows["orbit-helper"]["scope"] == "dev"
    if major == 1:
        assert rows["orbit"]["direct"] and rows["orbit"]["depends_on"] == ["orbit-leaf"]
        assert rows["orbit-tool"]["depends_on"] == ["orbit-helper"]
    else:
        assert "depends_on" not in rows["orbit"] and "direct" not in rows["orbit"]


def test_mix_literal_alias_optional_and_sources():
    rows = read_rows("hex/mix.lock")
    assert rows["orbit"]["depends_on"] == ["orbit_leaf"]
    assert rows["orbit_leaf"]["depends_on"] == []
    assert rows["orbit_private"]["origin"] == "url"
    assert rows["orbit_git"]["origin"] == "git" and "depends_on" not in rows["orbit_git"]


def test_haskell_freeze_ranges_and_pantry_sources():
    assert set(read_rows("cabal/cabal.project.freeze")) == {"orbit", "orbit-leaf"}
    rows = read_rows("stack/stack.yaml.lock")
    assert rows["orbit-leaf"]["version"] == "0.5"
    assert rows["orbit-local"]["origin"] == "git" and rows["orbit-local"]["version"] == "1.10"
    rows = extract_file_inventory("cabal.project.freeze", "constraints: any.orbit >=1.0 && <2, any.other ==3.*")
    assert [(r["package"], r["version"], r["version_kind"]) for r in rows] == [
        ("orbit", "1.0", "declared_minimum"), ("other", "", "declared_minimum")]


def test_renv_edges_use_recorded_requirements():
    rows = read_rows("r/renv.lock")
    assert rows["orbit"]["version"] == "1.0-2" and rows["orbit"]["depends_on"] == ["orbitLeaf"]
    assert rows["orbitLeaf"]["depends_on"] == []
    assert rows["orbitLocal"]["origin"] == "path" and "depends_on" not in rows["orbitLocal"]


def test_cabal_custom_active_repository_keeps_pin_with_unknown_origin():
    row, = extract_file_inventory("cabal.project.freeze",
                                  "active-repositories: hackage.haskell.org:merge,\n   mirror:override\n"
                                  "constraints: any.orbit ==1.2")
    assert (row["origin"], row["version"], row["version_kind"]) == ("unknown", "1.2", "exact")


@pytest.mark.parametrize("schema", ["0.1", "0.2", "0.3"])
def test_conan_early_package_references(schema):
    import json
    nodes = {"0": {"pref": None, "requires": {"orbit/1.0": "1"} if schema == "0.1" else ["1"]},
             "1": {"pref": "orbit/1.0@#abcdef:012345#abcdef", "build_requires": ["2"]},
             "2": {"pref": "orbit-tool/1.2@testing/dev:abcdef"}}
    with collect_issues() as issues:
        rows = extract_file_inventory("conan.lock", json.dumps({"version": schema, "graph_lock": {"nodes": nodes}}))
    assert not issues.malformed and not issues.missing
    root, tool = rows
    assert root["version"] == "1.0" and root["direct"] and root["depends_on"] == ["orbit-tool"]
    assert tool["scope"] == "dev" and tool["origin"] == "url"


def test_vcpkg_override_and_registry_precedence():
    import json
    config = {"default-registry": None, "registries": [
        {"kind": "filesystem", "packages": ["orbit*"]},
        {"kind": "git", "repository": "https://github.com/microsoft/vcpkg", "packages": ["orbit-leaf"],
         "baseline": "a" * 40}]}
    manifest = {"dependencies": ["orbit-leaf", "orbit-tools", "unmatched"], "vcpkg-configuration": config,
                "overrides": [{"name": "orbit-leaf", "version-semver": "1.2.3", "port-version": 2}]}
    leaf, tools, unmatched = extract_file_inventory("vcpkg.json", json.dumps(manifest))
    assert leaf["requirement"] == "=1.2.3#2" and leaf["version_kind"] == "declared_minimum"
    assert leaf["origin"] == "registry" and leaf["registry_baseline"] == "a" * 40
    assert tools["origin"] == "path" and unmatched["origin"] == "unknown"
    config["overlay-ports"] = ["overlay"]
    assert all(r["origin"] == "unknown" for r in extract_file_inventory("vcpkg.json", json.dumps(manifest)))


def test_mix_invalid_edges_preserve_selected_package():
    text = '%{"orbit": {:hex, :orbit, "1.0", "fixture", [:mix], [{:bad, "1", [123]}], "hexpm"}}'
    with collect_issues() as issues:
        row, = extract_file_inventory("mix.lock", text)
    assert issues.malformed and row["version"] == "1.0" and "depends_on" not in row


def test_renv_bare_na_and_posit_cran_mirror():
    # renv writes R's NA unquoted and records Posit Package Manager as RSPM/P3M.
    text = """{"R": {"Version": "4.4.1", "Repositories": [{"Name": "CRAN", "URL": "https://cran.example.org"}]},
      "Packages": {
        "orbitfs": {"Package": "orbitfs", "Version": "1.6.4", "Source": "Repository", "Repository": "RSPM",
                    "RemoteRepos": "https://packagemanager.posit.co/cran/latest", "Requirements": []},
        "orbitglue": {"Package": "orbitglue", "Version": "1.7.0", "Source": "Repository", "Repository": "P3M",
                      "RemoteRepos": "https://p3m.dev/cran/__linux__/jammy/latest"},
        "orbitbio": {"Package": "orbitbio", "Version": "2.0.0", "Source": "Repository", "Repository": "BioCsoft"},
        "orbitself": {"Package": "orbitself", "Version": "1.0.7", "OS_type": NA, "Repository": "CRAN",
                      "Source": "Repository", "Requirements": []}}}"""
    rows = {r["package"]: r for r in extract_file_inventory("renv.lock", text)}
    assert rows["orbitfs"]["origin"] == rows["orbitglue"]["origin"] == rows["orbitself"]["origin"] == "registry"
    assert rows["orbitbio"]["origin"] == "unknown"
    assert rows["orbitself"]["version"] == "1.0.7"


def test_renv_declared_repository_name_pointing_at_cran():
    text = """{"R": {"Repositories": [{"Name": "MyMirror", "URL": "https://mirror.example.org/cran/"}]},
      "Packages": {"orbit": {"Package": "orbit", "Version": "1.0", "Source": "Repository", "Repository": "MyMirror"}}}"""
    row, = extract_file_inventory("renv.lock", text)
    assert row["origin"] == "registry"
