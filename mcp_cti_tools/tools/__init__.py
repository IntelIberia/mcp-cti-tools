"""Registry of the tools the server exposes."""

from collections import namedtuple

from . import checkhost, iocs, phia, snowflake

Tool = namedtuple("Tool", "name title description schema func")

REGISTRY = {
    t.name: t
    for t in [
        Tool(
            "extract_iocs",
            "Extract IOCs",
            "Pull IPs, domains, URLs, hashes (MD5/SHA1/SHA256), CVEs and BTC addresses "
            "out of a text. Undoes defanging (hxxp, [.]) and can return defanged output.",
            iocs.SCHEMA,
            iocs.run,
        ),
        Tool(
            "snowflake_to_date",
            "Snowflake to date",
            "Convert an X/Twitter or Discord snowflake ID into the UTC time it was created.",
            snowflake.SCHEMA,
            snowflake.run,
        ),
        Tool(
            "phia_probability",
            "PHIA probability yardstick",
            "Map a percentage to its PHIA yardstick term, or a term to its range. "
            "English by default, Spanish with lang='es'.",
            phia.SCHEMA,
            phia.run,
        ),
        Tool(
            "check_checkhost",
            "check-host.net result",
            "Fetch the result of a check-host.net check and summarise it per country (OK / fail).",
            checkhost.SCHEMA,
            checkhost.run,
        ),
    ]
}


_PY_TYPES = {"string": str, "boolean": bool, "object": dict, "array": list}


def _is_type(value, name):
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, _PY_TYPES[name])


def check_arguments(args, schema):
    """Minimal check of tool arguments against the tool's input schema.

    Not a full validator: it covers what the schemas in this package use.
    """
    errors = []
    if not isinstance(args, dict):
        return ["'arguments' must be an object"]
    props = schema.get("properties", {})
    for req in schema.get("required", []):
        if req not in args:
            errors.append("missing required field '%s'" % req)
    for key, value in args.items():
        if key not in props:
            if schema.get("additionalProperties") is False:
                errors.append("unknown field '%s'" % key)
            continue
        sub = props[key]
        types = sub.get("type")
        types = types if isinstance(types, list) else [types]
        if not any(_is_type(value, t) for t in types):
            errors.append("'%s' must be of type %s" % (key, " or ".join(types)))
            continue
        if "enum" in sub and value not in sub["enum"]:
            errors.append("'%s' is not one of %s" % (key, sub["enum"]))
        if "minimum" in sub and value < sub["minimum"]:
            errors.append("'%s' is below the minimum %s" % (key, sub["minimum"]))
        if "maximum" in sub and value > sub["maximum"]:
            errors.append("'%s' is above the maximum %s" % (key, sub["maximum"]))
        if "items" in sub and isinstance(value, list):
            allowed = sub["items"].get("enum")
            for i, item in enumerate(value):
                if allowed and item not in allowed:
                    errors.append("'%s[%d]' is not one of %s" % (key, i, allowed))
    return errors
