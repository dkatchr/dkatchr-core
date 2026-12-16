"""Data-only readers and row validation for package-manager locks."""

import re

import yaml

from dkatchr.parsers._diagnostics import malformed, unresolved

try:
    from yaml import CBaseLoader as LockfileLoader
except ImportError:
    from yaml import BaseLoader as LockfileLoader


def yaml_lock(text):
    # Treat versions and names as strings, including 1.10 and YAML keywords.
    return mapping(yaml.load(text, Loader=LockfileLoader))


def sequence(value):
    if isinstance(value, list):
        return value
    return malformed()


def mapping(value):
    if isinstance(value, dict):
        return value
    malformed()
    return {}


def locked(name, version, **fields):
    if not isinstance(name, str) or not name:
        malformed()
        return None
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][\w.+~-]*", version):
        unresolved(name)
        return None
    return {"package": name, "version": version, "version_source": "lockfile",
            "version_kind": "exact", **fields}
