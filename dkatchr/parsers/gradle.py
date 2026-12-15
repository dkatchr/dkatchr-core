"""Static Gradle dependency notation. Build scripts are never executed."""

import posixpath
import re

from dkatchr.parsers._common import ancestors, declared_version, tomllib
from dkatchr.parsers._diagnostics import report_issue


def _test_config(name):
    return bool(re.search(r"(?:^test|Test)(?:[A-Z_.-]|$)", name))


def _covers(lock, config):
    """Match a literal configuration or its standard source-set classpaths."""
    configs = lock["configurations"]
    if config in configs:
        return True
    match = re.fullmatch(r"(.*?)(implementation|api|compileOnly|runtimeOnly)", config, re.I)
    if not match:
        return False
    prefix, role = match.groups()
    classpaths = ["CompileClasspath", "RuntimeClasspath"]
    if role.lower() == "compileonly":
        classpaths = classpaths[:1]
    elif role.lower() == "runtimeonly":
        classpaths = classpaths[1:]
    return any((prefix + cp if prefix else cp[0].lower() + cp[1:]) in configs for cp in classpaths)


def from_gradle_lockfile(text, issues=None, path="gradle.lockfile"):
    locked = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([^\s:=]+):([^\s:=]+):([^\s:=]+)=(.*)", line.strip())
        if not match and line.strip() and not line.strip().startswith(("#", "empty=")):
            report_issue(issues, path, "Maven", "Invalid Gradle lock entry", invalid=True)
        if match:
            group, name, version, configs = match.groups()
            locked.setdefault((f"{group}:{name}", version), set()).update(
                c.strip() for c in configs.split(",") if c.strip())
    rows = []
    for (package, version), configs in locked.items():
        row = {"package": package, "version": version, "version_source": "resolved",
               "version_kind": "exact", "configurations": sorted(configs)}
        if configs and all(_test_config(c) for c in configs):
            row["scope"] = "dev"
        rows.append(row)
    return rows


def _catalog(text):
    data = tomllib.loads(text)
    libraries = {}
    versions = data.get("versions", {})
    for alias, spec in data.get("libraries", {}).items():
        if isinstance(spec, str):
            coord = spec
        elif isinstance(spec, dict):
            module = spec.get("module") or f"{spec.get('group', '')}:{spec.get('name', '')}"
            version = spec.get("version", "")
            if isinstance(version, dict):
                version = versions.get(version.get("ref", ""), version.get("require", ""))
            coord = f"{module}:{version}"
        else:
            continue
        libraries[re.sub("[-_]", ".", alias)] = coord
    return libraries


# Keep quoted expressions intact while splitting a script into statements.
_TOKENS = re.compile(r"""//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{}();\n]|[^/"'{}();\n]+|.""")


def _declarations(script):
    stack, pieces, parens = [], [], 0
    for match in _TOKENS.finditer(script + "\n"):
        tok = match[0]
        if tok.startswith(("//", "/*")):
            continue
        if tok == "(":
            parens += 1
        elif tok == ")":
            parens = max(0, parens - 1)
        if tok in ("{", "}") or (tok in ("\n", ";") and not parens):
            statement = "".join(pieces).strip()
            if tok == "\n" and statement.endswith(","):
                pieces.append(" ")
                continue
            if stack and stack[-1] == "dependencies" and statement:
                yield statement
            if tok == "{":
                stack.append(statement)
            elif tok == "}" and stack:
                stack.pop()
            pieces = []
        else:
            pieces.append(tok)


def _value(expr, props):
    if not expr:
        return ""
    if expr.startswith(("'", '"')) and expr.endswith(expr[0]):
        value = expr[1:-1]
        if expr[0] == '"':
            value = re.sub(r"\$\{([\w.]+)\}|\$(\w+)",
                           lambda m: props.get((m[1] or m[2]).removeprefix("project."), m[0]), value)
        return value
    return props.get(expr.removeprefix("project."), "")


def _coordinate(arg, props, catalog):
    if re.fullmatch(r"libs\.[\w.]+", arg):
        return catalog.get(arg[5:], "")
    if arg.startswith(('"', "'")):
        return _value(arg, props)
    kotlin_map = re.fullmatch(r"mapOf\s*\((.*)\)", arg, re.S)
    if kotlin_map:
        arg = kotlin_map[1]
    elif arg.startswith("[") and arg.endswith("]"):
        arg = arg[1:-1]
    fields = {}
    for field in arg.strip().rstrip(",").split(","):
        if kotlin_map:
            match = re.fullmatch(r'\s*"(group|name|version)"\s+to\s+(.*?)\s*', field, re.S)
        else:
            match = re.fullmatch(r"\s*(group|name|version)\s*[:=]\s*(.*?)\s*", field, re.S)
        if not match:
            return ""
        fields[match[1]] = _value(match[2], props)
    return ":".join(fields.get(k, "") for k in ("group", "name", "version"))


def resolve_gradle_project(files, issues=None):
    out = {p: from_gradle_lockfile(t, issues, p) for p, t in files.items()
           if posixpath.basename(p) == "gradle.lockfile"}
    catalogs = {}
    for path, text in files.items():
        if posixpath.basename(path) not in ("build.gradle", "build.gradle.kts"):
            continue
        dirs = list(ancestors(path))
        props, catalog = {}, {}
        for d in reversed(dirs):
            if any(posixpath.join(d, f) in files for f in ("settings.gradle", "settings.gradle.kts")):
                props, catalog = {}, {}
            for line in files.get(posixpath.join(d, "gradle.properties"), "").splitlines():
                m = re.match(r"^\s*([\w.-]+)\s*[=:]\s*(.*?)\s*$", line)
                if m:
                    props[m[1]] = m[2]
            source = posixpath.join(d, "gradle/libs.versions.toml")
            if source in files:
                if source not in catalogs:
                    try:
                        catalogs[source] = _catalog(files[source])
                    except (ValueError, AttributeError, TypeError, RecursionError):
                        catalogs[source] = {}
                        report_issue(issues, source, "Maven", "Invalid Gradle version catalog", invalid=True)
                catalog = catalogs[source]
        # A script assignment can shadow a literal from gradle.properties.
        for assignment in re.finditer(r"(?m)^\s*(?:(?:val|var|def)\s+|(?:project\.|ext\.)?)(\w+)\s*(?::[^=\n]+)?=(?!=)", text):
            props.pop(assignment[1], None)
        locks = out.get(posixpath.join(dirs[0], "gradle.lockfile"), [])
        rows = out[path] = []
        for statement in _declarations(text):
            m = re.fullmatch(r"(\w+)\s*(.*)", statement, re.S)
            if not m or m[1] == "constraints":
                continue
            config, arg = m.groups()
            if arg.startswith("(") and arg.endswith(")"):
                arg = arg[1:-1].strip()
            wrapped = re.fullmatch(r"(?:platform|enforcedPlatform)\s*\((.*)\)", arg, re.S)
            if wrapped:
                arg = wrapped[1].strip()
            coord = _coordinate(arg, props, catalog)
            parts = coord.split(":")
            if len(parts) >= 2 and all(re.fullmatch(r"[\w.-]+", p) for p in parts[:2]):
                package = ":".join(parts[:2])
                if any(lock["package"] == package and _covers(lock, config) for lock in locks):
                    continue
                version = declared_version(parts[2]) if len(parts) == 3 else ""
                if version and not version.endswith("+") and not version.startswith("latest."):
                    row = {"package": package, "version": version, "version_source": "declared",
                           "version_kind": "declared_minimum", "requirement": parts[2], "configurations": [config]}
                    if _test_config(config):
                        row["scope"] = "dev"
                    rows.append(row)
                    continue
            report_issue(issues, path, "Maven", "Unresolved Gradle dependency declaration")
    return out


def from_gradle_build(text):
    return resolve_gradle_project({"build.gradle": text})["build.gradle"]
