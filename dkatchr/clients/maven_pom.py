"""Fetch immutable release POMs only from Maven Central."""

import hashlib
import os
from pathlib import Path
import re
import tempfile
import xml.etree.ElementTree as ET

import requests

from dkatchr.clients.ratelimit import TokenBucket
from dkatchr.config import MAVEN_CENTRAL_URL, MAVEN_POM_MAX_BYTES, MAVEN_POM_RPS, MAVEN_POM_TIMEOUT
from dkatchr.logger import log


class MavenPomClient:
    def __init__(self, cache_dir: str | Path):
        self.directory = Path(cache_dir) / "maven-poms"
        self.bucket = TokenBucket(MAVEN_POM_RPS)

    def get_pom(self, group: str, artifact: str, version: str) -> bytes | None:
        parts = [*group.split("."), artifact, version]
        if (not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._+-]*", part) for part in parts)
                or version.upper().endswith("-SNAPSHOT") or version.upper() in {"LATEST", "RELEASE"}):
            return None
        relative = "/".join([*parts, f"{artifact}-{version}.pom"])
        path = self.directory / (hashlib.sha256(relative.encode()).hexdigest() + ".pom")
        try:
            with path.open("rb") as f:
                cached = f.read(MAVEN_POM_MAX_BYTES + 1)
            if len(cached) <= MAVEN_POM_MAX_BYTES and ET.fromstring(cached).tag.split("}")[-1] == "project":
                return cached
        except (OSError, ET.ParseError, ValueError, LookupError):
            pass
        self.bucket.acquire()
        try:
            with requests.get(MAVEN_CENTRAL_URL + relative, timeout=MAVEN_POM_TIMEOUT,
                              stream=True, allow_redirects=False) as resp:
                if resp.status_code != 200:
                    log(f"[Maven Central] POM unavailable (HTTP {resp.status_code})")
                    return None
                data = bytearray()
                for chunk in resp.iter_content(65536):
                    data.extend(chunk)
                    if len(data) > MAVEN_POM_MAX_BYTES:
                        log("[Maven Central] POM exceeds size limit")
                        return None
            if ET.fromstring(data).tag.split("}")[-1] != "project":
                return None
        except (OSError, ET.ParseError, ValueError, LookupError):
            log("[Maven Central] Could not read release POM")
            return None
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as tmp:
                try:
                    tmp.write(data)
                    tmp.close()
                    os.replace(tmp.name, path)
                finally:
                    Path(tmp.name).unlink(missing_ok=True)
        except OSError:
            log("[Maven Central] Could not cache release POM")
        return bytes(data)
