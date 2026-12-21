"""PHIA Probability Yardstick, in English or Spanish.

The bands leave gaps on purpose (6-9 %, 21-24 %, ...) so nobody pretends to
a precision that is not there. A percentage that falls in a gap gets the
closest band and a warning.
"""

import unicodedata

# (min, max, English term, Spanish term)
BANDS = [
    (0, 5, "remote chance", "posibilidad remota"),
    (10, 20, "highly unlikely", "muy improbable"),
    (25, 35, "unlikely", "improbable"),
    (40, 50, "realistic possibility", "posibilidad realista"),
    (55, 75, "likely", "probable"),
    (80, 90, "highly likely", "muy probable"),
    (95, 100, "almost certain", "casi seguro"),
]

SYNONYMS = {
    "remote": "remote chance",
    "probable": "likely",
    "likely or probable": "likely",
    "very unlikely": "highly unlikely",
    "very likely": "highly likely",
    "poco probable": "unlikely",
    "altamente improbable": "highly unlikely",
    "altamente probable": "highly likely",
    "casi con certeza": "almost certain",
}

LANGS = ("en", "es")


def _norm(text):
    text = unicodedata.normalize("NFKD", text.strip().lower())
    return "".join(c for c in text if not unicodedata.combining(c))


def _band_dict(band, lang):
    low, high, en, es = band
    return {"term": en if lang == "en" else es, "term_en": en, "term_es": es,
            "range": "%d-%d %%" % (low, high), "min": low, "max": high}


def percent_to_term(p, lang="en"):
    """Map a percentage (0-100) to its PHIA term."""
    p = float(p)
    if not 0 <= p <= 100:
        raise ValueError("percentage must be between 0 and 100")
    for band in BANDS:
        if band[0] <= p <= band[1]:
            out = _band_dict(band, lang)
            out["percent"] = p
            return out

    # It is in a gap: look at the two neighbouring bands.
    idx = 0 if lang == "en" else 1
    for below, above in zip(BANDS, BANDS[1:]):
        if below[1] < p < above[0]:
            d_below, d_above = p - below[1], above[0] - p
            if d_below == d_above:
                # Tie: pick the band closer to 50 %, the more cautious one.
                chosen = below if p > 50 else above
            else:
                chosen = below if d_below < d_above else above
            out = _band_dict(chosen, lang)
            out["percent"] = p
            out["in_gap"] = True
            out["candidates"] = [below[2 + idx], above[2 + idx]]
            out["warning"] = (
                "%g %% falls between two bands. The yardstick leaves that gap on "
                "purpose; check whether the estimate is really that precise." % p
            )
            return out
    raise AssertionError("unreachable")


def term_to_range(term, lang="en"):
    """Map a term (English or Spanish) to its percentage range."""
    wanted = _norm(term)
    wanted = _norm(SYNONYMS.get(wanted, wanted))
    for band in BANDS:
        if wanted in (_norm(band[2]), _norm(band[3])):
            return _band_dict(band, lang)
    valid = ", ".join(b[2] for b in BANDS)
    raise ValueError("unknown term: %r. Valid terms: %s" % (term, valid))


SCHEMA = {
    "type": "object",
    "properties": {
        "percent": {
            "type": "number",
            "minimum": 0,
            "maximum": 100,
            "description": "Probability in %. Returns the PHIA term.",
        },
        "term": {
            "type": "string",
            "description": "PHIA term in English or Spanish. Returns the range.",
        },
        "lang": {
            "type": "string",
            "enum": list(LANGS),
            "default": "en",
            "description": "Language of the returned 'term' field.",
        },
    },
    "additionalProperties": False,
}


def run(args):
    """MCP entry point."""
    lang = args.get("lang", "en")
    has_p = args.get("percent") is not None
    has_t = bool(args.get("term"))
    if has_p == has_t:
        raise ValueError("pass either 'percent' or 'term', not both")
    if has_p:
        return percent_to_term(args["percent"], lang)
    out = term_to_range(args["term"], lang)
    out["scale"] = [_band_dict(b, lang) for b in BANDS]
    return out
