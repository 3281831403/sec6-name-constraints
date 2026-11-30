"""X.509 name constraints evaluation for DNS, IP, email and directory names."""

from __future__ import annotations

import ipaddress

_NAME_FORMS = ("dns", "ip", "email", "directory")


def _norm_dns(value):
    if not isinstance(value, str):
        raise ValueError("invalid DNS name")
    text = value.strip().lower()
    if not text:
        raise ValueError("invalid DNS name")
    if text.endswith("."):
        text = text[:-1]
    if not text:
        raise ValueError("invalid DNS name")
    labels = text.split(".")
    if any(not label for label in labels):
        raise ValueError("invalid DNS name")
    if len(text) > 253:
        raise ValueError("invalid DNS name")
    return text


def _dns_constraint(value):
    if not isinstance(value, str):
        raise ValueError("invalid DNS constraint")
    text = value.strip().lower()
    if not text:
        raise ValueError("invalid DNS constraint")
    if text.startswith("."):
        text = text[1:]
    return _norm_dns(text)


def _ip_constraint(value):
    if not isinstance(value, str):
        raise ValueError("invalid IP constraint")
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError("invalid IP constraint") from exc
    return str(network)


def _email_constraint(value):
    if not isinstance(value, str) or not value:
        raise ValueError("invalid email constraint")
    if "@" in value:
        local, _, host = value.rpartition("@")
        if not local or not host:
            raise ValueError("invalid email constraint")
        return local + "@" + _norm_dns(host)
    return _dns_constraint(value)


def _directory_constraint(value):
    if not isinstance(value, dict) or not value:
        raise ValueError("invalid directory constraint")
    result = {}
    for key, item in value.items():
        if not isinstance(key, str) or not key or not isinstance(item, str):
            raise ValueError("invalid directory constraint")
        result[key] = item
    return result


def parse_constraints(spec):
    """Validate and normalise a constraint set."""
    if not isinstance(spec, dict):
        raise ValueError("invalid constraints")
    extra = set(spec) - {"permitted", "excluded"}
    if extra:
        raise ValueError("invalid constraints")
    result = {"permitted": [], "excluded": []}
    for bucket in ("permitted", "excluded"):
        entries = spec.get(bucket, [])
        if not isinstance(entries, (list, tuple)):
            raise ValueError("invalid constraints")
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"type", "value"}:
                raise ValueError("invalid constraint entry")
            kind = entry["type"]
            value = entry["value"]
            if kind == "dns":
                normalised = _dns_constraint(value)
            elif kind == "ip":
                normalised = _ip_constraint(value)
            elif kind == "email":
                normalised = _email_constraint(value)
            elif kind == "directory":
                normalised = _directory_constraint(value)
            else:
                raise ValueError("unsupported name form")
            result[bucket].append({"type": kind, "value": normalised})
    return result


def _normalise_name(name):
    if not isinstance(name, dict) or not name:
        raise ValueError("invalid name")
    extra = set(name) - set(_NAME_FORMS)
    if extra:
        raise ValueError("invalid name")
    forms = {}
    for kind in _NAME_FORMS:
        if kind not in name:
            continue
        value = name[kind]
        if kind == "directory":
            if not isinstance(value, dict) or not value:
                raise ValueError("invalid name")
            forms[kind] = _directory_constraint(value)
        else:
            if not isinstance(value, str) or not value:
                raise ValueError("invalid name")
            forms[kind] = value
    if not forms:
        raise ValueError("invalid name")
    return forms


def match_dns(name, constraint):
    """Return True when a DNS name satisfies a DNS subtree constraint."""
    host = _norm_dns(name)
    base = _norm_dns(constraint)
    if host == base:
        return True
    if not host.endswith("." + base):
        return False
    return True


def match_ip(name, constraint):
    """Return True when an address falls inside a network constraint."""
    try:
        address = ipaddress.ip_address(name)
        network = ipaddress.ip_network(constraint, strict=False)
    except ValueError as exc:
        raise ValueError("invalid IP name") from exc
    if address.version != network.version:
        raise ValueError("address family mismatch")
    return (int(address) & int(network.netmask)) == int(network.network_address)


def match_email(name, constraint):
    """Return True when a mailbox satisfies an email constraint."""
    if not isinstance(name, str) or "@" not in name:
        raise ValueError("invalid email name")
    local, _, host = name.rpartition("@")
    if not local or not host:
        raise ValueError("invalid email name")
    if "@" in constraint:
        c_local, _, c_host = constraint.rpartition("@")
        if not c_local or not c_host:
            raise ValueError("invalid email constraint")
        return local == c_local and host.lower() == c_host.lower()
    return match_dns(host, constraint)


def match_directory(name, constraint):
    """Return True when a subject directory name contains the constraint RDNs."""
    if not isinstance(name, dict) or not name:
        raise ValueError("invalid directory name")
    if not isinstance(constraint, dict) or not constraint:
        raise ValueError("invalid directory constraint")
    for key, value in constraint.items():
        wanted = name.get(key)
        if not isinstance(wanted, str) or wanted.lower() != value.lower():
            return False
    return True


def _matches(kind, name_value, constraint_value):
    if kind == "dns":
        return match_dns(name_value, constraint_value)
    if kind == "ip":
        return match_ip(name_value, constraint_value)
    if kind == "email":
        return match_email(name_value, constraint_value)
    return match_directory(name_value, constraint_value)


def check_name(name, constraints):
    """Evaluate one name against permitted and excluded subtrees."""
    forms = _normalise_name(name)
    rules = parse_constraints(constraints)

    excluded = rules["excluded"]
    for rule in excluded:
        if rule["type"] in forms and _matches(rule["type"], forms[rule["type"]], rule["value"]):
            return {"permitted": False, "reason": "excluded"}

    for kind, value in forms.items():
        permitted_for_kind = [
            rule["value"] for rule in rules["permitted"] if rule["type"] == kind
        ]
        if not permitted_for_kind:
            continue
        if not any(_matches(kind, value, rule) for rule in permitted_for_kind):
            return {"permitted": False, "reason": "not-permitted"}
    return {"permitted": True, "reason": "ok"}