"""Regex IOC extraction, plus defang and refang."""

import hashlib
import re

# Order matters: long patterns ("[://]") before short ones.
_REFANG = [
    (re.compile(r"hxxp(s?)", re.I), lambda m: "http" + m.group(1).lower()),
    (re.compile(r"fxp", re.I), "ftp"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
    (re.compile(r"\s?\[dot\]\s?|\s?\(dot\)\s?", re.I), "."),
    (re.compile(r"\[at\]|\(at\)", re.I), "@"),
]

# File extensions that the domain regex would otherwise take for TLDs.
_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta",
    "txt", "log", "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm",
    "ppt", "pptx", "png", "jpg", "jpeg", "gif", "bmp", "svg", "json",
    "xml", "html", "htm", "php", "asp", "aspx", "jsp", "py", "tmp",
    "dat", "bin", "lnk", "iso", "img", "msi", "jar", "ini", "cfg", "csv",
    "rar", "7z", "gz", "tar", "db", "sqlite", "md", "yml", "yaml",
}

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
# A trailing dot is fine (end of sentence), a trailing ".5" is not.
RE_IPV4 = re.compile(rf"(?<!\d)(?<!\d\.){_OCTET}(?:\.{_OCTET}){{3}}(?!\d|\.\d)")
RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]+", re.I)
RE_DOMAIN = re.compile(
    r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])",
    re.I,
)
RE_MD5 = re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])", re.I)
RE_SHA1 = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", re.I)
RE_SHA256 = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", re.I)
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RE_BTC_LEGACY = re.compile(r"(?<![A-Za-z0-9])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?![A-Za-z0-9])")
RE_BTC_BECH32 = re.compile(r"(?<![A-Za-z0-9])bc1[ac-hj-np-z02-9]{11,71}(?![A-Za-z0-9])", re.I)

TYPES = ("ipv4", "domains", "urls", "md5", "sha1", "sha256", "cves", "btc")


def refang(text):
    """Undo the usual defang forms (hxxp, [.], [dot], ...)."""
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def defang(value):
    """Return the IOC in a non-clickable form (hxxp and [.])."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    value = re.sub(r"^ftp", "fxp", value, flags=re.I)
    value = value.replace("://", "[://]")
    # Only touch the dots in the host part so paths stay readable.
    if "[://]" in value:
        scheme, rest = value.split("[://]", 1)
        host, sep, path = rest.partition("/")
        return scheme + "[://]" + host.replace(".", "[.]") + sep + path
    return value.replace(".", "[.]")


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58check_ok(address):
    number = 0
    for char in address:
        number = number * 58 + _B58.index(char)
    zeros = len(address) - len(address.lstrip("1"))
    raw = b"\x00" * zeros + number.to_bytes((number.bit_length() + 7) // 8, "big")
    if len(raw) != 25:
        return False
    body, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] == checksum


def _bech32_ok(address):
    address = address.lower()
    hrp, _, data = address.rpartition("1")
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    values += [charset.index(c) for c in data]
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((top >> i) & 1) else 0
    # 1 = bech32 (segwit v0), 0x2bc830a3 = bech32m (taproot)
    return chk in (1, 0x2BC830A3)


def _unique(values):
    seen = []
    for v in values:
        if v not in seen:
            seen.append(v)
    return seen


def _clean_url(url):
    return url.rstrip(".,;:!?)]}'\"")


def extract(text, do_refang=True, types=None):
    """Return a dict type -> list of unique IOCs, in order of appearance."""
    if do_refang:
        text = refang(text)
    types = set(TYPES if types is None else types)
    out = {}

    if "urls" in types:
        out["urls"] = _unique(_clean_url(u) for u in RE_URL.findall(text))
    if "ipv4" in types:
        out["ipv4"] = _unique(RE_IPV4.findall(text))
    if "domains" in types:
        domains = [d.lower() for d in RE_DOMAIN.findall(text)]
        out["domains"] = _unique(d for d in domains if d.rsplit(".", 1)[-1] not in _FILE_EXTENSIONS)
    if "md5" in types:
        out["md5"] = _unique(h.lower() for h in RE_MD5.findall(text))
    if "sha1" in types:
        out["sha1"] = _unique(h.lower() for h in RE_SHA1.findall(text))
    if "sha256" in types:
        out["sha256"] = _unique(h.lower() for h in RE_SHA256.findall(text))
    if "cves" in types:
        out["cves"] = _unique(c.upper() for c in RE_CVE.findall(text))
    if "btc" in types:
        found = [a for a in RE_BTC_LEGACY.findall(text) if _base58check_ok(a)]
        found += [a for a in RE_BTC_BECH32.findall(text) if _bech32_ok(a)]
        out["btc"] = _unique(found)
    return out


SCHEMA = {
    "type": "object",
    "properties": {
        "text": {
            "type": "string",
            "description": "Free text: report, post, log line, email...",
        },
        "refang": {
            "type": "boolean",
            "description": "Undo hxxp, [.], [dot] before searching. Default true.",
            "default": True,
        },
        "defang_output": {
            "type": "boolean",
            "description": "Return URLs, domains and IPs in non-clickable form.",
            "default": False,
        },
        "types": {
            "type": "array",
            "items": {"type": "string", "enum": list(TYPES)},
            "description": "Only these IOC types. All of them if omitted.",
        },
    },
    "required": ["text"],
    "additionalProperties": False,
}


def run(args):
    """MCP entry point."""
    out = extract(args["text"], args.get("refang", True), args.get("types"))
    if args.get("defang_output"):
        for key in ("urls", "domains", "ipv4"):
            if key in out:
                out[key] = [defang(v) for v in out[key]]
    out["total"] = sum(len(v) for v in out.values())
    return out
