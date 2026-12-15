"""Atomic snapshots shared by the registry metadata and ranking feeds."""

import json
import os
from tempfile import NamedTemporaryFile


def read_snapshot(path: str, schema: int) -> dict | None:
    try:
        with open(path, encoding="utf-8") as stream:
            data = json.load(stream)
        if (isinstance(data, dict) and data.get("schema") == schema
                and isinstance(data.get("fetched_at"), int)):
            return data
    except (OSError, ValueError):
        pass
    return None


def write_snapshot(path: str, data: dict) -> None:
    tmp = None
    try:
        with NamedTemporaryFile(dir=os.path.dirname(path), mode="w",
                                encoding="utf-8", delete=False) as stream:
            tmp = stream.name
            json.dump(data, stream)
        os.replace(tmp, path)
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
