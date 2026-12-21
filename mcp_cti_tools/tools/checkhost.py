"""Per-country summary of a check-host.net result.

Only ever talks to https://check-host.net. If you pass a full link, the ID
is pulled out of it and the rest is ignored.
"""

import json
import re
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .. import __version__

BASE = "https://check-host.net"
TIMEOUT = 15
RE_ID = re.compile(r"^[A-Za-z0-9]{4,64}$")
RE_LINK = re.compile(r"/(?:check-report|check-result)/([A-Za-z0-9]{4,64})/?")


def _tls_context():
    try:
        import certifi
    except ImportError:
        return ssl.create_default_context()
    return ssl.create_default_context(cafile=certifi.where())


def get_json(path):
    """GET on check-host.net with Accept: application/json."""
    req = urllib.request.Request(
        BASE + path,
        headers={"Accept": "application/json", "User-Agent": "mcp-cti-tools/" + __version__},
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=_tls_context()) as resp:
        return json.loads(resp.read().decode("utf-8"))


def normalize_id(value):
    """Accept the bare ID or a check-report / check-result link."""
    value = value.strip()
    if "://" in value:
        link = urlsplit(value)
        m = RE_LINK.fullmatch(link.path)
        if link.scheme not in ("http", "https") or link.netloc.lower() != "check-host.net" or not m:
            raise ValueError("not a valid check-host link: %r" % value)
        value = m.group(1)
    if not RE_ID.fullmatch(value):
        raise ValueError("not a valid check-host ID: %r" % value)
    return value


def classify(result):
    """Return ('ok' | 'fail' | 'pending', detail) for one node.

    The format depends on the check type, so it is guessed from the shape.
    """
    if result is None:
        return "pending", "no answer yet"
    if not isinstance(result, list) or not result:
        return "fail", "empty answer"
    first = result[0]
    if first is None:
        return "fail", "node could not resolve the host"

    # ping: [[["OK", 0.04, "1.2.3.4"], ["TIMEOUT", 3.0], ...]]
    if isinstance(first, list) and first and isinstance(first[0], list):
        oks = sum(1 for p in first if p and p[0] == "OK")
        return ("ok" if oks else "fail"), "%d/%d pings OK" % (oks, len(first))

    # http: [[1, 0.13, "OK", "200", "1.2.3.4"]]
    if isinstance(first, list):
        if not first:
            return "fail", "empty answer"
        if first[0] == 1:
            code = first[3] if len(first) > 3 else ""
            return "ok", "HTTP %s" % code
        reason = first[2] if len(first) > 2 and first[2] else "error"
        return "fail", str(reason)

    if isinstance(first, dict):
        if "error" in first:
            return "fail", str(first["error"])
        # dns: {"A": [...], "AAAA": [...], "TTL": 300}
        if "A" in first or "AAAA" in first:
            records = (first.get("A") or []) + (first.get("AAAA") or [])
            return ("ok" if records else "fail"), "%d records" % len(records)
        # tcp / udp: {"time": 0.03, "address": "1.2.3.4"}
        if "time" in first:
            return "ok", "%.3f s" % float(first["time"])
        if "timeout" in first:
            return "fail", "timeout"
    return "fail", "unknown format"


def node_country(node, nodes):
    info = nodes.get(node) or {}
    loc = info.get("location") or []
    if loc:
        return loc[0].upper(), (loc[2] if len(loc) > 2 else "")
    # Without the node list, the hostname prefix is usually the country (es1.node...).
    return re.sub(r"\d.*$", "", node.split(".")[0]).upper() or "??", ""


def summarize(results, nodes):
    """Group each node's result by country."""
    countries = {}
    totals = {"ok": 0, "fail": 0, "pending": 0}
    for node in sorted(results):
        state, detail = classify(results[node])
        country, city = node_country(node, nodes)
        c = countries.setdefault(country, {"ok": 0, "fail": 0, "pending": 0, "nodes": []})
        c[state] += 1
        totals[state] += 1
        c["nodes"].append({"node": node, "city": city, "state": state, "detail": detail})
    return {"totals": totals, "countries": countries}


SCHEMA = {
    "type": "object",
    "properties": {
        "id": {
            "type": "string",
            "description": "Check ID or a https://check-host.net/check-report/<id> link",
        },
        "use_node_list": {
            "type": "boolean",
            "default": True,
            "description": "Fetch /nodes/hosts to get country and city for each node.",
        },
    },
    "required": ["id"],
    "additionalProperties": False,
}


def run(args):
    """MCP entry point."""
    check_id = normalize_id(args["id"])
    try:
        results = get_json("/check-result/" + check_id)
    except urllib.error.HTTPError as e:
        raise RuntimeError("check-host answered %s for %s" % (e.code, check_id))
    except urllib.error.URLError as e:
        raise RuntimeError("could not reach check-host: %s" % e.reason)
    if not isinstance(results, dict) or not results:
        raise RuntimeError("check-host returned no results for %s (expired ID?)" % check_id)

    nodes = {}
    if args.get("use_node_list", True):
        try:
            data = get_json("/nodes/hosts")
            nodes = data.get("nodes", {}) if isinstance(data, dict) else {}
            if not isinstance(nodes, dict):
                nodes = {}
        except (urllib.error.URLError, ValueError):
            nodes = {}  # fall back to the hostname prefix

    out = summarize(results, nodes)
    out["id"] = check_id
    out["report"] = BASE + "/check-report/" + check_id
    return out
