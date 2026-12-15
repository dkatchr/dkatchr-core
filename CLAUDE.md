# Core inventory

Project resolution and coverage run before repository-wide deduplication. Keep Go graph selection tied to each member's `go` directive and apply workspace selection and replacements before emitting rows. Go 1.17+ registry selections and explicit registry replacement versions are exact. Local Go sources resolve to paths. Checksums can corroborate a selection. Before Go 1.17 (no pruned graph) a go.mod omits most indirect modules, so modules named only by its go.sum are reported once each, at the highest checksummed version, as `inferred`; never drop them silently.

A pom's own `<dependencyManagement>` entries that no declaration claims are reported as `inferred` (`version_source` "managed"): they pin transitives the build may pull. Imported BOMs (`scope` import) are not reported.

For a NuGet package/version found in several files, preserve every contributing path in `source_files`. Consumers comparing directories use this list, falling back to `file` for a single source. The primary attribution prefers a declaration, then restored evidence, then an inferred dependency. Version precision describes the strongest evidence for the repository-wide row. Each project's coverage diagnostic describes its own evidence.

Exercise these rules through the scanner with synthetic manifests in `tests/test_inventory_coverage.py` and through the parsers in `tests/test_build_projects.py`.
