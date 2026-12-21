"""Snowflake IDs (X/Twitter and Discord) to UTC timestamps."""

from datetime import datetime, timezone

# Milliseconds since 1970 where each counter starts.
EPOCHS = {
    "twitter": 1288834974657,  # 2010-11-04T01:42:54.657Z
    "discord": 1420070400000,  # 2015-01-01T00:00:00Z
}
ALIASES = {"x": "twitter", "tweet": "twitter", "twitter": "twitter", "discord": "discord"}


def _iso(ms):
    moment = datetime.fromtimestamp(ms // 1000, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (ms % 1000)


def convert(snowflake_id, platform="twitter", now_ms=None):
    """Return the creation time and the internal fields of the snowflake."""
    platform = ALIASES.get(str(platform).strip().lower())
    if platform is None:
        raise ValueError("unsupported platform (use twitter, x or discord)")
    raw = str(snowflake_id).strip()
    if not raw.isdigit():
        raise ValueError("the ID must be an integer: %r" % snowflake_id)
    n = int(raw)
    if n >= 2 ** 64:
        raise ValueError("the ID does not fit in 64 bits, not a snowflake")

    ms = (n >> 22) + EPOCHS[platform]
    out = {"id": raw, "platform": platform, "utc": _iso(ms), "epoch_ms": ms}
    if platform == "twitter":
        out.update(datacenter=(n >> 17) & 0x1F, worker=(n >> 12) & 0x1F, sequence=n & 0xFFF)
    else:
        out.update(worker=(n >> 17) & 0x1F, process=(n >> 12) & 0x1F, increment=n & 0xFFF)

    warnings = []
    if platform == "twitter" and n < 2 ** 32:
        # Tweets before November 2010 had sequential IDs.
        warnings.append("very low ID: probably pre-snowflake, the date is not reliable")
    if now_ms is None:
        now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    if ms > now_ms:
        warnings.append("the computed date is in the future: check the platform or the ID")
    if warnings:
        out["warnings"] = warnings
    return out


SCHEMA = {
    "type": "object",
    "properties": {
        "id": {
            "type": ["string", "integer"],
            "description": "Tweet, user, message or channel ID. Pass it as a string to avoid precision loss.",
        },
        "platform": {
            "type": "string",
            "enum": ["twitter", "x", "discord"],
            "default": "twitter",
        },
    },
    "required": ["id"],
    "additionalProperties": False,
}


def run(args):
    """MCP entry point."""
    return convert(args["id"], args.get("platform", "twitter"))
