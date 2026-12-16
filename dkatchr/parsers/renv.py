"""R renv package records. Only CRAN records are CRAN advisory candidates."""

import json
import re

from dkatchr.parsers._diagnostics import malformed
from dkatchr.parsers._locked import locked, mapping


# renv serialises an R NA as a bare `NA` (e.g. `"OS_type": NA`), which is not JSON.
_BARE_NA = re.compile(r'(:\s*)NA(?=\s*[,}\]])')
# CRAN served through Posit Package Manager: renv records the repository as RSPM/P3M/PPM
# and the URL path names the cran source (".../cran/latest", ".../cran/__linux__/...").
_POSIT_CRAN = re.compile(r"^https?://(?:packagemanager\.(?:posit|rstudio)\.co(?:m)?|p3m\.dev)/(?:[^/]+/)?cran/", re.I)


def _load(text):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_BARE_NA.sub(r"\1null", text))


def _cran_repositories(lock):
    """Repository names the lockfile itself declares, mapped to their URL."""
    names = {"CRAN"}
    for repo in (mapping(lock.get("R")).get("Repositories") or []):
        repo = mapping(repo)
        url = str(repo.get("URL") or "")
        if repo.get("Name") and ("cran" in url.lower()):
            names.add(repo["Name"])
    return names


def _is_cran(record, cran_names):
    repository = record.get("Repository")
    if repository in cran_names:
        return True
    return bool(_POSIT_CRAN.match(str(record.get("RemoteRepos") or record.get("Repository") or "")))


def from_renv_lock(text):
    lock = _load(text)
    packages = mapping(lock.get("Packages"))
    cran_names = _cran_repositories(lock)
    rows = []
    for key, raw in packages.items():
        record = mapping(raw)
        source = record.get("Source")
        if source == "Repository" and _is_cran(record, cran_names):
            origin = "registry"
        elif source in ("GitHub", "GitLab", "Bitbucket", "git"):
            origin = "git"
        elif source == "Local":
            origin = "path"
        else:
            origin = "unknown"
        row = locked(record.get("Package", key), record.get("Version"), origin=origin)
        if row:
            if "Requirements" in record:
                children = record["Requirements"]
                if isinstance(children, list) and all(isinstance(n, str) for n in children):
                    row["depends_on"] = children
                else:
                    malformed()
            rows.append(row)
    return rows
