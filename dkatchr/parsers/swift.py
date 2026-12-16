"""SwiftPM records the complete selection, without dependency edges."""

import json
import re
from urllib.parse import urlsplit

from dkatchr.parsers._diagnostics import malformed, report_issue
from dkatchr.parsers._locked import locked, mapping, sequence


def _coordinate(location):
    if not isinstance(location, str):
        return None
    # OSV SwiftURL records use host/owner/repository. Preserve path case.
    location = re.sub(r"^git@([\w.-]+):", r"ssh://git@\1/", location)
    try:
        url = urlsplit(location)
        port = url.port
    except ValueError:
        return None
    path = url.path.rstrip("/").removesuffix(".git")
    if (url.scheme not in ("https", "http", "ssh", "git") or not re.fullmatch(r"[A-Za-z0-9.-]+", url.hostname or "")
            or not re.fullmatch(r"/[\w.~-]+(?:/[\w.~-]+)+", path)
            or any(part in (".", "..") for part in path.split("/"))):
        return None
    return url.hostname + (f":{port}" if port else "") + path


def from_resolved(text):
    doc = json.loads(text)
    schema = doc.get("version")
    if type(schema) != int or schema not in (1, 2, 3):
        return malformed()
    pins = doc["object"]["pins"] if schema == 1 else doc["pins"]
    rows = []
    for entry in sequence(pins):
        pin = mapping(entry)
        state = mapping(pin.get("state"))
        kind = "remoteSourceControl" if schema == 1 else pin.get("kind")
        name = pin.get("package") or pin.get("identity")
        coordinate = _coordinate(pin.get("repositoryURL") or pin.get("location"))
        source = "git" if coordinate and kind == "remoteSourceControl" else "unknown"
        version = state.get("version")
        if not version and re.fullmatch(r"[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64}", str(state.get("revision"))):
            version = state["revision"]
            report_issue(None, "", "SwiftURL", "swift_revision_without_version")
        if source == "unknown":
            report_issue(None, "", "SwiftURL", "swift_source_without_repository_url")
        row = locked(coordinate if source == "git" else name, version, origin=source)
        if row:
            rows.append(row)
    return rows
