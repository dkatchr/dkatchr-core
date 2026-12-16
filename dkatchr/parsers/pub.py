"""Dart/Flutter pub lockfile selections and direct/dev classification."""

from dkatchr.parsers._diagnostics import malformed
from dkatchr.parsers._locked import locked, mapping, yaml_lock


def from_pubspec_lock(text):
    packages = mapping(yaml_lock(text).get("packages"))
    rows = []
    for name, raw in packages.items():
        entry = mapping(raw)
        source = entry.get("source")
        if source == "hosted":
            description = entry.get("description")
            if isinstance(description, dict):
                name = description.get("name", name)
                url = description.get("url")
                if isinstance(url, str) and url:
                    # pub.dartlang.org is the previous URL of the default hosted service.
                    origin = "registry" if url.rstrip("/") in ("https://pub.dev", "https://pub.dartlang.org") else "url"
                else:
                    malformed()
                    origin = "unknown"
            elif description == name:
                # Legacy scalar description selects the default hosted source.
                origin = "registry"
            else:
                malformed()
                origin = "unknown"
        else:
            origin = source if source in ("git", "path", "sdk") else "unknown"
        row = locked(name, entry.get("version"), origin=origin)
        if row:
            dependency = entry.get("dependency")
            if dependency in ("direct dev", "direct main", "direct overridden"):
                row["direct"] = True
            elif dependency == "transitive":
                row["indirect"] = True
            if dependency == "direct dev":
                row["scope"] = "dev"
            rows.append(row)
    return rows
