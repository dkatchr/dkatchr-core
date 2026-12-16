"""Read the literal subset of Elixir used by Mix locks, without executing code."""

import json
import re

from dkatchr.parsers._diagnostics import malformed, unresolved
from dkatchr.parsers._locked import locked

_TOKEN = re.compile(r'\s+|\#[^\n]*|"(?:[^"\\]|\\.)*"|%\{|=>|[\w.-]+|[][{}:,]')


class _Literals:
    def __init__(self, text):
        self.tokens = []
        pos = 0
        for match in _TOKEN.finditer(text):
            if match.start() != pos:
                raise ValueError("invalid Mix literal")
            pos = match.end()
            token = match[0]
            if not token.isspace() and not token.startswith("#"):
                self.tokens.append(token)
        if pos != len(text):
            raise ValueError("invalid Mix literal")
        self.pos = 0

    def take(self):
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def value(self):
        token = self.take()
        if token in ("%{", "{", "["):
            end = "]" if token == "[" else "}"
            values = []
            while self.tokens[self.pos] != end:
                item = self.value()
                if self.tokens[self.pos] in (":", "=>"):
                    self.take()
                    item = (item, self.value())
                values.append(item)
                if self.tokens[self.pos] != end and self.take() != ",":
                    raise ValueError("missing separator")
            self.take()
            if token == "%{":
                return dict(values)
            return tuple(values) if token == "{" else values
        if token == ":":
            token = self.take()
        if token.startswith('"'):
            return json.loads(token)
        if re.fullmatch(r"[\w.-]+", token):
            return token
        raise ValueError("unexpected Mix literal")


def _edges(deps, entries):
    if isinstance(deps, list):
        edges = []
        for dep in deps:
            if not (isinstance(dep, tuple) and len(dep) == 3 and isinstance(dep[0], str)
                    and isinstance(dep[2], list) and all(isinstance(pair, tuple) and len(pair) == 2
                                                         and isinstance(pair[0], str) for pair in dep[2])):
                break
            opts = dict(dep[2])
            name = opts.get("hex", dep[0])
            if not isinstance(name, str):
                break
            if opts.get("optional") != "true" or dep[0] in entries:
                edges.append(name)
        else:
            return edges
    malformed()
    return None


def from_mix_lock(text):
    reader = _Literals(text)
    entries = reader.value()
    if not isinstance(entries, dict) or reader.pos != len(reader.tokens):
        return malformed()
    rows = []
    for app, entry in entries.items():
        if not isinstance(entry, tuple) or len(entry) < 3:
            malformed()
            continue
        source, name, version = entry[:3]
        if source == "hex":
            # Older Hex lock tuples omitted repo (hexpm was the only source).
            origin = "registry" if len(entry) < 7 or entry[6] == "hexpm" else "url"
            row = locked(name, version, origin=origin)
            if row and len(entry) >= 6:
                edges = _edges(entry[5], entries)
                if edges is not None:
                    row["depends_on"] = edges
        elif source == "git" and re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", str(version)):
            row = locked(app, version, origin="git")
        else:
            unresolved(app)
            continue
        if row:
            rows.append(row)
    return rows
