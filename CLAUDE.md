# Core inventory

Treat successfully read blank manifests as zero-row inputs. Decode BOM-marked UTF-8 and UTF-16 consistently for contents, blobs and tarballs. Check for missing payloads before normalizing text. Skip blank inputs before file, runtime and project parsing. Return their sorted paths in `empty_manifests` on fresh and cached scans without triggering retries. Preserve `fetch_failed` for failed reads and `parse_failed` for malformed non-empty files. Failed project reads retain a placeholder for dependent project diagnostics.

Project resolution and coverage run before repository-wide deduplication. Keep Go graph selection tied to each member's `go` directive and apply workspace selection and replacements before emitting rows. Go 1.17+ registry selections and explicit registry replacement versions are exact. Local Go sources resolve to paths. Checksums can corroborate a selection. Before Go 1.17 (no pruned graph) a go.mod omits most indirect modules, so modules named only by its go.sum are reported once each, at the highest checksummed version, as `inferred`; never drop them silently.

A pom's own `<dependencyManagement>` entries that no declaration claims are reported as `inferred` (`version_source` "managed"): they pin transitives the build may pull. Imported BOMs (`scope` import) are not reported.

Keep Maven profiles separate during property interpolation, version management and transitive expansion. Only `activeByDefault=true` joins the base model. Other profiles contribute `conditional` rows marked `profile:<id>` with any activation kinds in parentheses. Carry the marker into findings. Merge alternative paths with ` | ` and clear the marker when a default path reaches the same package version. A conditional pin must never override a default version or block resolution of the default tree.

For a NuGet package/version found in several files, preserve every contributing path in `source_files`. Consumers comparing directories use this list, falling back to `file` for a single source. The primary attribution prefers a declaration, then restored evidence, then an inferred dependency. Version precision describes the strongest evidence for the repository-wide row. Each project's coverage diagnostic describes its own evidence.

Exercise these rules through the scanner with synthetic manifests in `tests/test_inventory_coverage.py` and through the parsers in `tests/test_build_projects.py`.

SwiftPM, CocoaPods, Pub, Conan, vcpkg, Hex, Haskell and renv use the normal inventory and coverage seams. Preserve locked transitive packages. Emit `depends_on` only for formats that record edges, and apply development scope only from explicit lock evidence. Preserve distinct public and non-public rows through deduplication. The OSV query and finding paths share the same eligibility check. SwiftURL uses versioned repository coordinates. CocoaPods has inventory and public metadata coverage.

Resolve vcpkg manifests, configuration and installed status within the same project. Baselines identify registry revisions. Uninstalled port declarations retain their requirement and appear in project coverage. A Stack snapshot or Swift revision can be pinned while its package list or release version remains unresolved. Coverage records these gaps alongside the usable inventory.

Public metadata and ranked-name feeds have independent capability sets in the registry clients. Keep endpoint definitions and rate limits in `dkatchr/config.py`. Use synthetic lock fixtures under `tests/fixtures/ecosystems/`, scanner coverage tests and offline registry replay to verify these contracts.

## OSV advisories

Keep the ID list interface shared by dependency and runtime scans. In `dkatchr/clients/osv.py`, retain the newest batch `modified` per ID across tuples and persist it alongside the IDs. Compare it with the full record's own `modified`. Measure `OSV_RECORD_MAX_AGE` from the last successful fetch. Revalidate old `OSV_RECORD_CACHE_SCHEMA` entries on use only. Preserve stale data on failure, log once and retry on the next lookup. Replay synthetic batch and detail responses offline in `tests/test_osv_client.py`.

## Runtime sources

Use `is_runtime_source` for both discovery and extraction. Skip directories in `THIRD_PARTY_DIRS` and match `RUNTIME_VENDORED_PATHS` as complete directory sequences at any depth. Keep standalone `lib/` and `libs/` eligible. Parse dependencies independently, even when a vendored manifest cannot supply a runtime or base image.

## Runtime advisories

Treat NVD `virtualMatchString` results as candidates. Check vulnerable application CPEs locally in `dkatchr/core/runtime_versions.py` using the runtime version ordering shared with CVE.org and runtime findings. Require an exact version with a compatible update or a bounded range. Count unbounded wildcards at debug level. Skip missing configurations and negated branches. An AND requires evidence for every branch from the queried runtime alone. Only matched `versionEndExcluding` values supply fixes.

The NVD product cache stores verified summaries. Bump `NVD_CPE_CACHE_SCHEMA` when matching changes so stale fallback also uses verified results. Keep per-CVE raw lookups independent. Replay synthetic NVD pages offline in `tests/test_nvd_client.py`.
