"""Framework independent parts of SCIM 2.0 (RFC 7643 / 7644)."""

import copy
import json
import re

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"


class ScimError(Exception):
    def __init__(self, status, detail, scim_type=None):
        super().__init__(detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type


_CLAUSE = re.compile(
    r"\s*(?P<attr>[\w.:$-]+(?:\[[^\]]*\])?(?:\.\w+)?)\s+"
    r"(?P<op>eq|co|sw|pr)\b"
    r"(?:\s*(?P<value>\"(?:[^\"\\]|\\.)*\"|true|false|\d+))?\s*",
    re.IGNORECASE,
)
_AND = re.compile(r"and\s+", re.IGNORECASE)
_PATH = re.compile(r"^(\w+)(?:\[(.+)\])?(?:\.(\w+))?$")


def parse_filter(expression):
    """Return a list of (attribute, operator, value), joined by AND."""
    error = ScimError(400, "Unsupported filter", "invalidFilter")
    clauses, pos = [], 0
    while True:
        match = _CLAUSE.match(expression, pos)
        if not match:
            raise error
        op, raw = match["op"].lower(), match["value"]
        if (op == "pr") != (raw is None):
            raise error
        value = None if raw is None else json.loads(raw.lower() if raw[0] != '"' else raw)
        attr = re.sub(r"\[[^\]]*\]", "", match["attr"]).lower()
        clauses.append((attr, op, value))
        pos = match.end()
        if pos == len(expression):
            return clauses
        joiner = _AND.match(expression, pos)
        if not joiner:
            raise error
        pos = joiner.end()


def _key(data, name):
    """Attribute names are case insensitive."""
    return next((k for k in data if k.lower() == name.lower()), name)


def _matches(item, expression):
    return all(
        str(item.get(_key(item, attr), "")).lower() == str(value).lower()
        for attr, op, value in parse_filter(expression)
        if op == "eq"
    )


def apply_patch(resource, operations):
    """Apply PatchOp operations to a copy of the resource dict.
    Removed attributes are set to None."""
    data = copy.deepcopy(resource)
    if not isinstance(operations, list) or not operations:
        raise ScimError(400, "Operations missing", "invalidSyntax")
    for operation in operations:
        op = str(operation.get("op", "")).lower()
        path, value = operation.get("path"), operation.get("value")
        if op not in ("add", "replace", "remove"):
            raise ScimError(400, "Unknown operation", "invalidSyntax")
        if path:
            _apply(data, op, path, value)
        elif op != "remove" and isinstance(value, dict):
            for sub_path, sub_value in value.items():
                _apply(data, op, sub_path, sub_value)
        else:
            raise ScimError(400, "Path missing", "noTarget")
    return data


def _apply(data, op, path, value):
    if path.lower().startswith((USER_SCHEMA.lower() + ":", GROUP_SCHEMA.lower() + ":")):
        path = path.rsplit(":", 1)[1]
    if path.lower().startswith("urn:"):
        return  # extension schemas (e.g. enterprise user) are not stored
    match = _PATH.match(path)
    if not match:
        raise ScimError(400, f"Invalid path {path}", "invalidPath")
    attr, selector, sub = match.groups()
    attr = _key(data, attr)
    current = data.get(attr)
    if selector:
        items = list(current or [])
        hits = [i for i in items if _matches(i, selector)]
        if op == "remove" and not sub:
            data[attr] = [i for i in items if i not in hits]
            return
        if not hits and op != "remove":
            new = {a: v for a, o, v in parse_filter(selector) if o == "eq"}
            items.append(new)
            hits = [new]
        for item in hits:
            if sub:
                item[_key(item, sub)] = None if op == "remove" else value
            else:
                item.update(value)
        data[attr] = items
    elif sub:
        target = dict(current or {})
        target[_key(target, sub)] = None if op == "remove" else value
        data[attr] = target
    elif isinstance(current, list):
        values = value if isinstance(value, list) else ([] if value is None else [value])
        if op == "replace":
            data[attr] = values
        elif op == "add":
            known = {i.get("value") for i in current}
            data[attr] = current + [i for i in values if i.get("value") not in known]
        else:  # remove all, or only the listed values
            drop = {i.get("value") for i in values}
            data[attr] = [i for i in current if drop and i.get("value") not in drop]
    elif isinstance(current, dict) and isinstance(value, dict) and op != "remove":
        data[attr] = {**current, **value}
    else:
        data[attr] = None if op == "remove" else value
