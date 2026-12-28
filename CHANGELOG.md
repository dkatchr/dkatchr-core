# Changelog

## 0.9.3 (unreleased)

- Runtime scans now ignore declarations under `wwwroot/lib/` and `wwwroot/libs/` at any depth, preventing false Node.js end-of-life findings from bundled libraries. The next scan refreshes cached inventories automatically.
- Maven inventory and findings now flag dependencies, managed versions and transitive packages found only in non-default profiles. The new `conditional` field identifies the profile and any activation kinds.
- OSV scans now pick up edited advisories, including new backport fixes. Full records refresh on use when a batch reports a newer revision or after seven days by default (`DKATCHR_OSV_RECORD_MAX_AGE` in seconds). Existing records refresh on first use after upgrading. A failed refresh leaves the cached advisory available.

## 0.9.2 (unreleased)

- Empty, whitespace-only and BOM-only manifests now contribute zero dependencies and appear in `empty_manifests` on fresh and cached scans. They no longer make inventory coverage incomplete. Unreadable files and malformed non-empty manifests still report failures.

## 0.9.1 (unreleased)

- Runtime scans now verify NVD candidates against the product, version and update in vulnerable CPE criteria. Unbounded wildcards, missing configurations and platform-only mentions no longer create NVD findings.
- Suggested NVD fixes come only from matching ranges. The first lookup after upgrading refreshes cached runtime summaries automatically.
