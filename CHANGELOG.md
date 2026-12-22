# Changelog

## 0.9.1 (unreleased)

- Runtime scans now verify NVD candidates against the product, version and update in vulnerable CPE criteria. Unbounded wildcards, missing configurations and platform-only mentions no longer create NVD findings.
- Suggested NVD fixes come only from matching ranges. The first lookup after upgrading refreshes cached runtime summaries automatically.
