"""
Manifest dispatcher + ecosystem registry.

To add a new ecosystem:
1. Write a parser module under dkatchr/parsers/<eco>.py with functions that
   return list[dict] — each dict has {"package", "version", "version_source"}.
2. Register filenames in EXACT_MANIFESTS or extension matchers in SUFFIX_MANIFESTS.
3. Add the ecosystem label + a name-list field to ECOSYSTEM_NAME_FIELD so rules
   can target it.
4. Bump CACHE_SCHEMA in config.py if extractor semantics change.
"""

import re

from dkatchr.parsers import (
    cargo, cocoapods, composer, conan, go, gradle, haskell, hex, maven, npm, nuget,
    pub, pypi, python_locks, renv, ruby, swift, vcpkg,
)

# Exact filename → (ecosystem_label, parser_fn).
EXACT_MANIFESTS: dict[str, tuple[str, callable]] = {
    "Package.resolved": ("SwiftURL", swift.from_resolved),
    "Podfile.lock": ("CocoaPods", cocoapods.from_podfile_lock),
    "pubspec.lock": ("Pub", pub.from_pubspec_lock),
    "conan.lock": ("ConanCenter", conan.from_conan_lock),
    "vcpkg.json": ("vcpkg", vcpkg.from_manifest),
    "mix.lock": ("Hex", hex.from_mix_lock),
    "cabal.project.freeze": ("Hackage", haskell.from_cabal_freeze),
    "stack.yaml.lock": ("Hackage", haskell.from_stack_lock),
    "renv.lock": ("CRAN", renv.from_renv_lock),
    # npm
    "package.json":       ("npm",        npm.from_package_json),
    "package-lock.json":  ("npm",        npm.from_package_lock),
    "yarn.lock":          ("npm",        npm.from_yarn_lock),
    "pnpm-lock.yaml":     ("npm",        npm.from_pnpm_lock),
    "npm-shrinkwrap.json": ("npm", npm.from_shrinkwrap),
    "bun.lock":            ("npm", npm.from_bun_lock),
    "bun.lockb":           ("npm", npm.from_bun_lockb),
    # RubyGems
    "Gemfile":            ("RubyGems",   ruby.from_gemfile),
    "Gemfile.lock":       ("RubyGems",   ruby.from_gemfile_lock),
    # Maven / Gradle
    "pom.xml":            ("Maven",      maven.from_pom_xml),
    "build.gradle":       ("Maven",      gradle.from_gradle_build),
    "build.gradle.kts":   ("Maven",      gradle.from_gradle_build),
    "gradle.lockfile":    ("Maven",      gradle.from_gradle_lockfile),
    # NuGet
    "project.assets.json": ("NuGet",     nuget.from_project_assets),
    "packages.config":    ("NuGet",      nuget.from_packages_config),
    "packages.lock.json": ("NuGet",      nuget.from_packages_lock_json),
    # PyPI
    "requirements.txt":   ("PyPI",       pypi.from_requirements_txt),
    "Pipfile.lock":       ("PyPI",       pypi.from_pipfile_lock),
    "poetry.lock":        ("PyPI",       pypi.from_poetry_lock),
    "setup.py":           ("PyPI",       pypi.from_setup_py),
    "setup.cfg":          ("PyPI",       pypi.from_setup_cfg),
    "pyproject.toml":     ("PyPI",       pypi.from_pyproject_toml),
    "uv.lock":             ("PyPI", python_locks.from_uv_lock),
    "pdm.lock":            ("PyPI", python_locks.from_pdm_lock),
    "pylock.toml":         ("PyPI", python_locks.from_pylock),
    # Go
    "go.mod":             ("Go",         go.from_go_mod),
    "go.sum":             ("Go",         go.from_go_sum),
    # crates.io
    "Cargo.lock":         ("crates.io",  cargo.from_cargo_lock),
    "Cargo.toml":          ("crates.io", cargo.from_cargo_toml),
    # Composer
    "composer.json":      ("Packagist",  composer.from_composer_json),
    "composer.lock":      ("Packagist",  composer.from_composer_lock),
}

# Suffix matches for project files where the basename varies (e.g. *.csproj).
SUFFIX_MANIFESTS: list[tuple[str, str, callable]] = [
    (".csproj", "NuGet", nuget.from_csproj),
    (".fsproj", "NuGet", nuget.from_csproj),
    (".vbproj", "NuGet", nuget.from_csproj),
    (".deps.json", "NuGet", nuget.from_deps_json),
]

# Filename patterns for variants with no fixed name: requirements-dev.txt,
# requirements_prod.txt, dev-requirements.txt, requirements.in (pip-tools input).
PATTERN_MANIFESTS: list[tuple[re.Pattern, str, callable]] = [
    (re.compile(r"^pylock\.[\w.-]+\.toml$"), "PyPI", python_locks.from_pylock),
    (re.compile(r"^(?:[\w.-]+[-_.])?requirements(?:[-_.][\w.-]+)?\.(?:txt|in)$", re.IGNORECASE),
     "PyPI", pypi.from_requirements_txt),
]


def manifest_handler(filename: str) -> tuple[str, callable] | None:
    """Return (ecosystem, parser) if this filename is a known manifest, else None."""
    if filename in EXACT_MANIFESTS:
        return EXACT_MANIFESTS[filename]
    for suffix, eco, fn in SUFFIX_MANIFESTS:
        if filename.endswith(suffix):
            return (eco, fn)
    for pattern, eco, fn in PATTERN_MANIFESTS:
        if pattern.match(filename):
            return (eco, fn)
    return None


# Field on a rule that lists package names for a given ecosystem.
# Local rule fields include inventory-only ecosystems such as CocoaPods.
ECOSYSTEM_NAME_FIELD: dict[str, str] = {
    "SwiftURL": "swift_names",
    "CocoaPods": "cocoapods_names",
    "Pub": "pub_names",
    "ConanCenter": "conan_names",
    "vcpkg": "vcpkg_names",
    "Hex": "hex_names",
    "Hackage": "hackage_names",
    "CRAN": "cran_names",
    "npm":       "npm_names",
    "RubyGems":  "rubygems_names",
    "Maven":     "maven_names",
    "NuGet":     "nuget_names",
    "PyPI":      "pypi_names",
    "Go":        "go_names",
    "crates.io": "cargo_names",
    "Packagist": "composer_names",
}


def project_format(path: str) -> str | None:
    """Group project manifests with their supporting files for a single scan."""
    name = path.rsplit("/", 1)[-1]
    if name in ("vcpkg.json", "vcpkg-configuration.json") or vcpkg.is_status(path):
        return "vcpkg"
    if name == "pom.xml":
        return "Maven"
    if (name in ("build.gradle", "build.gradle.kts", "gradle.lockfile", "gradle.properties",
                 "settings.gradle", "settings.gradle.kts")
            or ("/" + path).endswith("/gradle/libs.versions.toml")):
        return "Gradle"
    if name in ("go.mod", "go.sum", "go.work"):
        return "Go"
    if (name in ("project.assets.json", "packages.lock.json")
            or name.endswith((".csproj", ".fsproj", ".vbproj", ".props", ".targets"))):
        return "NuGet"
    return None


def project_ecosystem(fmt):
    return "Maven" if fmt == "Gradle" else fmt
