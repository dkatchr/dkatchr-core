<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="dKatchr" src="assets/logo-light.png" width="360">
  </picture>
</p>

<p align="center">
  <a href="https://pypi.org/project/dkatchr/"><img alt="PyPI" src="https://img.shields.io/pypi/v/dkatchr"></a>
  <a href="https://pypi.org/project/dkatchr/"><img alt="Python versions" src="https://img.shields.io/pypi/pyversions/dkatchr"></a>
  <a href="https://github.com/dkatchr/dkatchr-core/blob/main/LICENSE"><img alt="License" src="https://img.shields.io/pypi/l/dkatchr"></a>
</p>

# dKatchr

Multi-ecosystem Software Composition Analysis (SCA) scanner for GitHub. Point it at one or more GitHub orgs (or a specific list of repos), and it discovers every dependency manifest across 16 package ecosystems, enriches findings against multiple vulnerability intelligence sources, and flags supply-chain risks that plain CVE scanning misses - dependency confusion, typosquatting, and unauthenticated internal-name exposure.

No CI pipeline changes, no agents, no per-repo setup. Connect a GitHub token, point at an org, get a CSV.

## Why this exists

Most free SCA tools stop at "does this version have a CVE." dKatchr adds the layers that actually decide whether you should care:

- **Exploitability, not just severity** - CVSS alone tells you how bad a bug *could* be. EPSS tells you the probability it's *actually* being exploited. CISA KEV tells you it already has been. dKatchr surfaces all three per finding, plus cross-references against ExploitDB and Metasploit for known public exploit code.
- **Supply-chain attack surface, not just known CVEs** - dependency confusion (an internal package name that also exists on the public registry) and typosquatting (a close-name lookalike of a popular package) are both live attack vectors with no CVE assigned. dKatchr detects both.
- **Reachability** - a vulnerable package sitting unused in a lockfile is a different risk than one your code actually imports. Level 1 reachability checks import-presence across the source tree before you spend time triaging.
- **Attribution** - every finding can be traced back to the commit and author who introduced that dependency line, so "who do I ask about this" isn't a separate investigation.

## Features

- **16 package ecosystems** cover JavaScript, Python, JVM, Ruby, Go, .NET, Rust, PHP, Swift, CocoaPods, Dart/Flutter, Conan, vcpkg, Elixir, Haskell and R.
- **OSV.dev enrichment** - batch CVE/advisory lookups against Google's open-source vulnerability database, with a two-tier cache to keep re-scans fast.
- **CISA KEV overlay** - flags findings with a documented history of active exploitation in the wild.
- **EPSS scoring** - attaches the daily-updated exploit-probability percentage from FIRST.org to every CVE-bearing finding.
- **Exploit intelligence** - cross-references ExploitDB and Metasploit module coverage per CVE, surfaced as a single "Has Exploit" signal.
- **Custom rules engine** - define your own package/version bans (exact match or regex) independent of OSV, with an optional reason code (`INTERNAL_VULNERABLE`, `ORG_BANNED`, `LICENSE_ISSUE`, `PRE_CVE`) for internal tracking.
- **Dependency confusion detection** - flags internal-looking package names (path/git/workspace dependencies, declared internal namespace patterns, or cross-repo mismatches) that also resolve on a public registry. On by default.
- **Typosquatting detection** - Damerau-Levenshtein distance against per-ecosystem top-package lists, gated by a mandatory registry-metadata check (recent creation / low downloads) to suppress false positives. Opt-in (fetches large feed data).
- **Level 1 reachability** - Aho-Corasick grep across a streamed repo tarball for import statements and ecosystem-idiomatic usage patterns (e.g. Bundler autoload conventions, `Rails::`, `JSON.parse`), so you know a flagged package is actually imported somewhere.
- **Dependency-graph (transitive) reachability** - a vulnerable package your code never imports can still be loaded by one it does (`certifi` via `requests`). With `--reachability`, dKatchr builds each repo's dependency graph from recorded lockfile edges (including uv, PDM, pylock, Bun, npm shrinkwrap, Poetry, Cargo, npm, Yarn, pnpm, Bundler, Composer and NuGet package locks and assets graphs) and, for formats with no edges (requirements.txt incl. `pip freeze` output, Pipfile.lock, go.mod), from registry metadata (PyPI wheel METADATA via PEP 658, the Go module proxy). A finding is REACHABLE when an imported package reaches it (the shortest chain lands in the `reachability_path` CSV column, e.g. `certifi <- requests`), UNUSED only when the graph *proves* nothing imported can load it, and UNKNOWN when edges or import checks are missing. Disable with `--no-dependency-graph`.
- **Language runtimes & base images** - finds the runtimes your code runs on (Ruby, Node, Python, Go, Java, .NET, PHP, Rust, Elixir, Erlang) in version files (`.ruby-version`, `.nvmrc`, `.tool-versions`, `go.mod`, `global.json`, ...), Dockerfiles (multi-stage, `ARG`), docker-compose, Kubernetes/Helm and CI workflows, resolves floating public image tags (`FROM ruby:3.2` -> the 3.2.x it ships today), and reports runtime CVEs merged from OSV + the official CVE list (CVE.org) + NVD, plus end-of-life release lines (endoflife.date). Imprecise versions (`go 1.20` in go.mod, Java `11`, `node 18`) report only the CVEs no patch on that release line fixes (plus end of life). Exact versions report each matching CVE. For NVD, the scanner checks the vulnerable product and version locally and skips wildcard versions with no bounds. On by default; `--no-runtimes` disables, `--no-cve-list` skips the one-time ~640 MB CVE list download.
- **Commit attribution ("Introduced By")** - one git-blame call per unique manifest file (GraphQL, cached by branch SHA) resolves each finding to the commit and author that introduced it.
- **SHA-keyed caching everywhere** - inventory, reachability, and attribution are all cached per repo branch SHA, so re-scanning an unchanged branch costs nothing.
- **Progress streaming** - every long-running phase (tarball download, per-repo scanning, confusion/typosquat lookups) reports structured progress, not silence.
- **Parallel, fault-isolated scanning** - one malformed manifest or one dead repo never aborts the run; it's logged, marked, and the scan continues.

## Supported manifests

| Ecosystem | Inventory | OSV advisory | Confusion | Typosquat |
|---|---|---|---|---|
| npm | `package.json`, `package-lock.json` and `npm-shrinkwrap.json` (v1–v3), `bun.lock` (text), `yarn.lock` (Classic and Berry), `pnpm-lock.yaml` (v5, v6, v9) | npm | Yes | Yes |
| PyPI | `requirements.txt` and requirements-file variants, `setup.py`, `setup.cfg`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `pylock.toml` and named `pylock.*.toml` files | PyPI | Yes | Yes |
| Maven / Gradle | `pom.xml` with profiles, local and Maven Central parents and imported BOMs, `build.gradle`, `build.gradle.kts`, `gradle.lockfile`, `gradle/libs.versions.toml`, `gradle.properties` | Maven | Yes | skipped_unsupported |
| RubyGems | `Gemfile`, `Gemfile.lock` | RubyGems | Yes | Yes |
| Go | `go.mod`, `go.work`, `go.sum` (checksum confirmation) | Go | Yes | skipped_unsupported |
| NuGet | `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `Directory.Build.props`, `Directory.Build.targets`, repository-local imported props/targets, `project.assets.json`, `packages.lock.json`, `packages.config`, `*.deps.json` | NuGet | Yes | Yes |
| crates.io | `Cargo.lock`, `Cargo.toml` declarations | crates.io | Yes | Yes |
| Packagist (PHP) | `composer.json`, `composer.lock` | Packagist | Yes | Yes |
| SwiftPM | `Package.resolved` v1, v2 and v3 | `SwiftURL` for versioned Git pins | skipped_unsupported | skipped_unsupported |
| CocoaPods | `Podfile.lock`, including subspecs | Unavailable | Yes | skipped_unsupported |
| Dart / Flutter | `pubspec.lock` | `Pub` | Yes | Yes |
| Conan | `conan.lock` from Conan 1 and 2 | `ConanCenter` | Yes | skipped_unsupported |
| vcpkg | `vcpkg.json`, `vcpkg-configuration.json`, installed status | `vcpkg` | Yes | skipped_unsupported |
| Elixir | `mix.lock` | `Hex` | Yes | Yes |
| Haskell | `cabal.project.freeze`, `stack.yaml.lock` | `Hackage` | Yes | Yes |
| R | `renv.lock` | `CRAN` | Yes | Yes |
| Runtimes & images | `.ruby-version`, `.nvmrc`, `.node-version`, `.python-version`, `.tool-versions`, `.java-version`, `.sdkmanrc`, `global.json`, `rust-toolchain(.toml)`, `mix.exs`, runtime fields of `go.mod` / `package.json` / `Gemfile` / `composer.json` / `pyproject.toml` / `pom.xml` / `build.gradle` / `*.csproj`, `Dockerfile*`, `docker-compose*.yml`, Kubernetes / Helm YAML, `.github/workflows/*.yml` | Runtime advisory sources | — | — |

Runtime and base image detection skips vendored directories at any depth, including `wwwroot/lib/`, `wwwroot/libs/`, `vendor/`, `bower_components/` and `jspm_packages/`. A bundled library’s `package.json` still contributes dependencies, but its `engines.node` field cannot trigger a Node.js upgrade recommendation for the app.

A successfully read manifest containing only whitespace, a UTF-8 or UTF-16 byte order mark, or no bytes contributes zero dependencies. Fresh and cached scan results list these paths in `empty_manifests`. They do not trigger an incomplete coverage warning or a retry.

The CLI warns for each repository with incomplete inventory coverage and prints totals even when the findings CSV is empty. If GitHub truncates a recursive tree, dKatchr walks the subtrees at the scanned commit. A failed subtree or manifest read leaves the available inventory usable and triggers a fresh scan at the next run. Binary `bun.lockb` appears as an unresolved project. Committing Bun’s text lockfile enables exact package inventory.

Inventory and finding rows carry `version_kind`. A pin or lockfile entry is `exact`, a declaration reduced to a version candidate is `declared_minimum`, and a transitive resolver result is `inferred`. The `requirement` field preserves the declaration’s version constraint, including its operators.

SwiftPM inventory uses each pinned Git repository’s host and case-sensitive path. A revision-only pin retains its commit and produces an unresolved-project diagnostic for version matching. CocoaPods subspecs contribute edges to the parent pod. Pub records direct, transitive and direct development dependencies. Conan 1 records graph edges and build contexts. Conan 2 lists selected recipes, including build and Python requirements. Hex records edges by package name, including installed optional dependencies. The advisory column uses the identifiers published by OSV. [OSV ecosystem definitions](https://ossf.github.io/osv-schema/#affectedpackage-field)

vcpkg manifests supply direct declarations, including feature dependencies, minimums and overrides. A registry baseline identifies a registry revision. The per-installation `vcpkg-lock.json` also tracks registry revisions. Only a checked-in `vcpkg_installed/vcpkg/status` supplies installed port versions and transitive edges. A declaration without installed evidence stays in `unresolved_projects`. [vcpkg versioning](https://learn.microsoft.com/en-us/vcpkg/users/versioning) · [vcpkg registry lockfile](https://github.com/microsoft/vcpkg-tool/pull/69)

Cabal freeze files supply solver pins and retain version constraints. Stack supplies the completed package locations in its lock. An external snapshot produces `stack_snapshot_packages_unavailable` because its package list is outside the lock. renv records package versions and any explicit requirements. CRAN advisory lookups use packages identified as CRAN repository records.

Maven profiles with `activeByDefault=true` count toward the default build. Other profiles keep their dependencies, managed pins and transitive packages in inventory with a `conditional` field such as `profile:extra` or `profile:extra (jdk)`. The scanner records property, JDK, OS and file activation without evaluating the build environment. The findings CSV includes the same field. It stays blank when the default build also includes that package version.

Gradle locks carry exact versions and their configurations. Build scripts contribute unlocked declarations, including referenced catalog aliases and platforms. For NuGet, a restored assets graph takes precedence over a package lock and project declarations for the same project.

When multiple files contribute the same NuGet package and version, the inventory row lists them in `source_files`. Use these paths to compare package sets per directory. The primary `file` used for attribution favors an explicit project declaration, followed by a restored graph, then a transitive inference. Coverage is assessed separately for each project before this merge.

Go inventory starts with direct and indirect `go.mod` requirements. For modules declaring Go 1.17 or later, the scanner records selected registry versions as `resolved` and `exact`. Older modules and modules without a Go directive contribute declared minimums. Workspace members share requirements, exclusions and replacements. A matching `go.sum` content checksum corroborates a required version. A stale checksum or a `/go.mod` checksum alone adds no package. Registry replacements use the replacement module and version. Local replacements carry their source path. A retraction found in a scanned module marks the matching version and preserves its requirement. [Go Modules Reference](https://go.dev/ref/mod#graph-pruning)

Each unresolved project counts once in the CLI summary. Engine consumers can inspect every reported reason in `unresolved_projects` by file path and ecosystem. Failed Maven Central lookups are eligible for retry after one hour, or sooner on a full rescan.

## Install

Requires Python 3.10+.

```bash
pip install dkatchr
```

Or, if you prefer CLI tools installed in their own isolated environment (recommended, avoids clashing with whatever's in your project virtualenvs):

```bash
pipx install dkatchr
```

### Install from source (latest, unreleased changes)

```bash
pip install git+https://github.com/dkatchr/dkatchr-core.git
```

Or clone and install locally for development:

```bash
git clone https://github.com/dkatchr/dkatchr-core.git
cd dkatchr-core
python3 -m venv venv && source venv/bin/activate
pip install -e .
```

`pyahocorasick` and `rapidfuzz` are C-extension dependencies. PyPI ships manylinux wheels for common platforms, so most installs get a prebuilt binary - if pip builds from source, you'll need a C toolchain (`gcc`/`clang`).

## Quick start

1. Create a GitHub Personal Access Token with read access to the repos/orgs you want to scan.
2. Copy the example env file and fill it in:

```bash
cp dkatchr/.env.example .env
# edit .env, set GITHUB_TOKEN=ghp_...
```

3. Run a scan:

```bash
dkatchr -o results.csv --orgs my-github-org --osv
```

(`python -m dkatchr` works identically if you prefer that form.)

That scans every repo in `my-github-org`, extracts all dependency manifests, enriches every finding against OSV + KEV + EPSS + exploit intel, and writes the results to `results.csv`. Dependency confusion detection runs by default; nothing else extra needs to be turned on to get a meaningful first scan.

### Common variations

```bash
# Scan specific repos instead of a whole org
python -m dkatchr -o results.csv --repos my-org/repo-one my-org/repo-two --osv

# See what would be scanned (repo count, cache hit/miss estimate) without scanning
python -m dkatchr -o results.csv --orgs my-github-org --dry-run

# Add reachability + commit attribution
python -m dkatchr -o results.csv --orgs my-github-org --osv --reachability --attribution

# Supply your own internal namespace patterns for confusion detection
python -m dkatchr -o results.csv --orgs my-github-org --internal-patterns patterns.json

# Turn on typosquat detection (off by default - fetches per-ecosystem top-package feeds)
python -m dkatchr -o results.csv --orgs my-github-org --typosquat

# Use custom package/version rules instead of (or alongside) OSV
python -m dkatchr -o results.csv --orgs my-github-org -c rules.json
```

Run `python -m dkatchr --help` for the full flag reference - every flag is self-documented, including defaults and rate-limit behavior.

### Custom rules format

```json
{
  "lodash_rule": {
    "description": "Track lodash, flag versions below 4.17.21",
    "reason": "INTERNAL_VULNERABLE",
    "npm_names": ["lodash"],
    "vulnerable_versions": ["4.17.20", "4.17.19"],
    "vulnerable_version_patterns": ["^[123]\\."]
  }
}
```

Supported name fields: `npm_names`, `pypi_names`, `maven_names`, `rubygems_names`, `go_names`, `nuget_names`, `cargo_names`, `composer_names`, `swift_names`, `cocoapods_names`, `pub_names`, `conan_names`, `vcpkg_names`, `hex_names`, `hackage_names`, `cran_names`.

### Internal namespace patterns (for confusion detection)

```json
[
  { "ecosystem": "npm", "pattern": "@my-org/*" },
  { "ecosystem": "PyPI", "pattern": "myorg-*" },
  { "ecosystem": "Maven", "pattern": "org.example.internal" },
  { "ecosystem": "Go", "pattern": "modules.example/*" }
]
```

### Public registry coverage

Confusion detection queries dependencies with internal-source or namespace evidence. Enable `--typosquat` to compare registry dependencies with a popularity feed. Each feed reports its usable name count, source, fetch time and staleness. `DKATCHR_TOP_PACKAGES_COUNT` sets the maximum number of names per ecosystem (default 5,000).

| Ecosystem | Confusion check | Typosquat ranking | Download signal |
|---|---|---|---|
| npm | Package or scoped name | npm-high-impact, freshness checked | Last month |
| PyPI | Normalized project name | Top PyPI Packages | Unknown |
| crates.io | Crate name | crates.io download ranking | Total |
| RubyGems | Gem name | RubyGems most downloaded (about 50 names) | Total |
| Packagist | Vendor/package | Packagist popular packages | Total |
| NuGet | Case-insensitive ID, with verified prefix ownership | NuGet Gallery total downloads | Total |
| Maven Central | Exact groupId:artifactId and public groupId | Unavailable | Unknown |
| Go | Exact module path, including vanity domains | Unavailable | Unknown |
| SwiftPM | skipped_unsupported (Git URL identity) | skipped_unsupported | Unknown |
| CocoaPods | Trunk pod metadata | skipped_unsupported | Unknown |
| Pub | pub.dev package metadata | pub.dev download ranking | Last 30 days when published |
| ConanCenter | ConanCenter recipe index | skipped_unsupported | Unknown |
| vcpkg | Built-in registry port index | skipped_unsupported | Unknown |
| Hex | hex.pm package metadata | hex.pm download ranking | Total |
| Hackage | Hackage package versions and upload time | Hackage recent downloads | Recent, when listed |
| CRAN | CRAN mirror on R-universe | R-universe package score in the CRAN universe | Last month when published |

`skipped_unsupported` identifies a check without a configured public lookup or popularity feed. A failed request for a supported registry leaves its data unknown. Popularity lists and package metadata come from the public services at scan time and use the existing TTL caches. [Pub API](https://pub.dev/help/api) · [Hex API](https://hex.pm/docs/api) · [Hackage API](https://hackage.haskell.org/api) · [R-universe API](https://docs.r-universe.dev/browse/api.html)

NuGet search marks an exact ID as verified when its owner holds the reserved prefix. A verified candidate that shares a NuGet owner with its close-name match is excluded from typosquat alerts. Separately owned lookalikes still go through the metadata check. Internal-name collisions still report this ownership evidence because the scan cannot establish who controls the internal source. NuGet Gallery search supplies the download-ordered pages through the v3 service index. [NuGet search metadata](https://learn.microsoft.com/en-us/nuget/api/search-query-service-resource) · [Gallery search implementation](https://github.com/NuGet/NuGetGallery/blob/main/src/NuGet.Services.SearchService.Core/Controllers/SearchController.cs)

Maven patterns can match either a groupId or a full coordinate. dKatchr checks the artifact’s metadata on Maven Central. If Central’s search service is unavailable, a confirmed artifact still produces a finding with unknown publication dates. When Central lists the group but lacks the exact artifact, dKatchr reports medium-severity namespace exposure. Go checks the public proxy for the declared module path. Both ecosystems have confusion-only coverage. The anonymous deps.dev dependents API accepts individual Maven versions and has no ecosystem ranking or Go dependent counts. [Central search](https://central.sonatype.org/search/rest-api-guide/) · [Go module proxy and index](https://index.golang.org/) · [deps.dev API](https://docs.deps.dev/api/v3alpha/)

## Configuration

All tunables (rate limits, cache TTLs, worker counts, reachability limits) are environment variables - see `dkatchr/.env.example` for the full list with defaults and explanations. Nothing is hardcoded that you'd need to patch the source to change.

Key ones to know:

| Variable | Purpose |
|---|---|
| `GITHUB_TOKEN` | Required for anything beyond a handful of unauthenticated requests. |
| `DKATCHR_GITHUB_RPS` / `DKATCHR_GITHUB_BURST` | GitHub API rate cap (default tuned for the 5,000 req/hr authenticated budget). |
| `DKATCHR_OSV_RPS` / `DKATCHR_OSV_BURST` | OSV.dev API rate cap. |
| `DKATCHR_WORKERS` | Per-repo parallelism. |
| `DKATCHR_OSV_RECORD_MAX_AGE` | Seconds before a full OSV advisory is due for refresh. Defaults to 604800 (7 days). |
| `DKATCHR_KEV_TTL` | Cache freshness window for the KEV catalog. |

## Caching

OSV package and version lookups are cached for 24 hours by default (`--osv-ttl`). When a [batch response](https://github.com/google/osv.dev/blob/master/docs/api/post-v1-querybatch.md) reports a newer `modified` timestamp, dKatchr fetches the full advisory on its next use. This picks up changes such as fixes backported to older release lines. Full records also refresh on use after seven days by default, even without another batch lookup.

After upgrading, dKatchr rechecks older cache files as scans use them. If OSV is unavailable, the scan uses the last cached advisory and retries on the next lookup. You can leave the cache in place.

Every external data source (OSV, KEV, EPSS, ExploitDB, Metasploit, registry metadata, top-package feeds, per-repo inventory) is cached to disk under `--cache-dir` (default `./data/cache`). If you suspect stale data or change parser logic locally:

```bash
# Force a full re-scan of everything
rm -rf data/cache/

# Force just a fresh CVE dataset
rm -rf data/cache/osv data/cache/kev data/cache/epss

# Force a fresh registry check for confusion/typosquat candidates
rm -rf data/cache/registry_meta/

# Force fresh dependency metadata for the dependency graph (permanent per
# package version - published metadata never changes)
rm -rf data/cache/dependency_meta/
```

## Architecture

```
dkatchr/
├── cli/        # argparse glue + orchestration (ThreadPoolExecutor for per-repo parallelism)
├── clients/    # one client per external system: GitHub, OSV, KEV, EPSS, ExploitDB,
│               # Metasploit, registry metadata, top-package feeds - each owns its own
│               # rate limiter and cache
├── core/       # pure logic, no I/O: scanning orchestration, rule matching, confusion
│               # detection, typosquat detection, reachability grep, attribution resolution
├── parsers/    # one module per ecosystem, each returning a plain list of dependency dicts
├── output/     # CSV schema + writer
└── storage/    # per-repo SHA-keyed JSON caches (inventory, reachability, attribution)
```

`core/` has zero knowledge of argparse, CSV, or threading - it's the part safe to reuse if you want to embed dKatchr's detection logic in something other than the bundled CLI.

## Known limitations

- The test suite (`tests/`, run with `PYTHONPATH=. pytest tests`) covers the dependency graph, parser edges, the dependency-metadata and NVD clients; most of `dkatchr/core/` and `dkatchr/parsers/` still has none (contributions welcome - they are pure functions with no I/O).
- Reachability is import-presence + usage-pattern detection, not full call-graph analysis - it won't catch reflection-based or dynamically-constructed import paths. The dependency graph inherits this: a package loaded by NAME rather than imported (Django `INSTALLED_APPS` strings, pytest plugins, gunicorn worker classes, tools run from npm scripts) is invisible, so what it loads can be missed.
- Dependency graph: Maven/Gradle are not covered (transitive resolution needs parent POMs and version mediation) - their findings keep plain import presence. sdist-only PyPI releases and private Go modules have unknown edges, and a private git/url dependency's import names can't be resolved from a registry - verdicts touching either become UNKNOWN, never UNUSED. Rust build-dependencies / proc-macros are treated as runtime edges. The graph is name-level (all versions of a package share a node) and keeps optional/extra edges - both over-approximate, never hide a path.
- PyPI download counts are unavailable upstream (the JSON API's count field is deprecated), so the typosquat metadata gate falls back to creation-date-only on PyPI.

## Contributing

Issues and PRs welcome. If you're adding a new ecosystem, see the docstring at the top of `dkatchr/parsers/__init__.py` for the four-step registration process. If you're touching `core/`, keep it pure - no argparse, no direct file I/O beyond what's passed in, no threading assumptions; parallelism belongs in `cli/`.

## License

MIT - see [LICENSE](LICENSE).
