"""Discover NuGet resources advertised by the public v3 service index."""

from urllib.parse import urlsplit

from dkatchr.config import NUGET_SERVICE_INDEX_URL


def normalize_version(version: str) -> str:
    """NuGet's normalized version string (the flat-container path segment):
    lowercase, at least three numeric parts, a zero fourth part dropped,
    build metadata removed. "1.0" -> "1.0.0", "4.0.0.0" -> "4.0.0"."""
    v = version.strip().lower().split("+", 1)[0]
    core, sep, pre = v.partition("-")
    parts = core.split(".")
    if all(p.isascii() and p.isdigit() for p in parts):
        parts = [p.lstrip("0") or "0" for p in parts]
        while len(parts) < 3:
            parts.append("0")
        if len(parts) == 4 and parts[3] == "0":
            parts = parts[:3]
        core = ".".join(parts)
    return core + (sep + pre if sep else "")


class NugetServiceIndex:
    def __init__(self):
        self.resources = []

    def resource(self, get, *types: str) -> str:
        if not self.resources:
            response = get(NUGET_SERVICE_INDEX_URL)
            response.raise_for_status()
            self.resources = response.json()["resources"]
        for kind in types:
            for resource in self.resources:
                if resource["@type"] == kind:
                    url = resource["@id"]
                    if urlsplit(url).scheme == "https":
                        return url
        raise ValueError("NuGet service index is missing a required HTTPS resource")
