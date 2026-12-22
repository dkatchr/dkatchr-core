"""Runtime version ordering and local NVD application CPE matching."""

import re


def version_key(v: str) -> list:
    """Natural-order key: numbers numerically, pre-release words before release."""
    v = (v or "").strip().lstrip("vV")
    v = re.split(r"[+]", v, maxsplit=1)[0]
    parts = [(2, int(t)) if t.isdigit() else (1, t.lower()) for t in re.findall(r"\d+|[A-Za-z]+", v)]
    return parts + [(1.5,)]


def _matches_criterion(cm: dict, prefix: str, version: str) -> bool | None:
    """None marks an unbounded wildcard for this product's debug count."""
    if not isinstance(cm, dict) or cm.get("vulnerable") is not True:
        return False
    criteria = cm.get("criteria")
    if not isinstance(criteria, str) or not criteria.lower().startswith(prefix):
        return False
    fields = criteria[len(prefix):].lower().split(":", 2)
    if len(fields) < 2:
        return False
    exact, update = fields[:2]

    # A runtime may spell the CPE update as a suffix (2.1.0p4 or 2.1.0-p4).
    # Keep every dotted numeric component in the version, even trailing zeros.
    parts = re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:[-_:]?([a-z][a-z0-9._-]*)|[-_:](\d+))?", version)
    if not parts:
        return False
    base, suffix, numeric_suffix = parts.groups()
    if exact not in ("*", base, version):
        return False

    bounded = False
    for side in ("Start", "End"):
        inclusive = f"version{side}Including"
        exclusive = f"version{side}Excluding"
        if inclusive in cm and exclusive in cm:
            return False
        if inclusive not in cm and exclusive not in cm:
            continue
        bounded = True
        bound = cm.get(inclusive, cm.get(exclusive))
        if not isinstance(bound, str) or not re.fullmatch(r"[vV]?[0-9][a-zA-Z0-9]*(?:[._+-][a-zA-Z0-9]+)*", bound):
            return False
        try:
            current, limit = version_key(version), version_key(bound)
        except ValueError:
            return False
        if current == limit and exclusive in cm:
            return False
        if (side == "Start" and current < limit) or (side == "End" and current > limit):
            return False
    if exact == "*" and not bounded:
        return None
    return update in ("*", suffix or numeric_suffix or "-")


def _satisfied(group: dict, branches: list[list[dict]]) -> list[dict]:
    """Keep evidence only from satisfied branches. A single runtime cannot
    establish another required product's presence or a negated condition."""
    operator = group.get("operator", "OR")
    if group.get("negate", False) is not False or operator not in ("OR", "AND"):
        return []
    if operator == "AND" and not all(branches):
        return []
    return [match for branch in branches for match in branch]


def nvd_runtime_match(configurations: list | None, vendor_product: str, version: str) -> tuple[list[str] | None, int]:
    """Return matched exclusive fixes (None means no match), and unbounded count."""
    if not isinstance(configurations, list):
        return None, 0
    prefix = f"cpe:2.3:a:{vendor_product}:".lower()
    version = version.lower()
    unbounded = 0
    matches = []
    for config in configurations:
        if not isinstance(config, dict) or not isinstance(config.get("nodes"), list):
            continue
        nodes = []
        for node in config["nodes"]:
            if not isinstance(node, dict) or not isinstance(node.get("cpeMatch"), list):
                nodes.append([])
                continue
            branches = []
            for cm in node["cpeMatch"]:
                matched = _matches_criterion(cm, prefix, version)
                if matched is None:
                    unbounded += 1
                branches.append([cm] if matched else [])
            nodes.append(_satisfied(node, branches))
        matches.extend(_satisfied(config, nodes))
    if not matches:
        return None, unbounded
    fixes = dict.fromkeys(cm["versionEndExcluding"] for cm in matches if "versionEndExcluding" in cm)
    return list(fixes), unbounded
