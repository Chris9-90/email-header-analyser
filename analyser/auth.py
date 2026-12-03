"""Read SPF, DKIM and DMARC results recorded by the receiving mail server."""

import re

RESULT_WORDS = "pass|fail|softfail|neutral|none|temperror|permerror|policy|bestguesspass"


def _first(pattern, text):
    m = re.search(pattern, text, re.I)
    return m.group(1).lower() if m else None


def check_authentication(parsed):
    """Return {'spf': ..., 'dkim': ..., 'dmarc': ..., 'dkim_domain': ..., 'notes': [...]}

    Each result is one of pass/fail/softfail/neutral/none/... or None if not recorded.
    """
    combined = " ".join(" ".join(h.split()) for h in parsed["authentication_results"])

    spf = _first(rf"\bspf=({RESULT_WORDS})", combined)
    dkim = _first(rf"\bdkim=({RESULT_WORDS})", combined)
    dmarc = _first(rf"\bdmarc=({RESULT_WORDS})", combined)
    dkim_domain = _first(r"header\.(?:d|i)=@?([\w.-]+)", combined)
    spf_domain = _first(r"smtp\.mailfrom=(?:[^@\s;]*@)?([\w.-]+)", combined)

    notes = []
    # Fall back to Received-SPF if Authentication-Results had no SPF result
    if not spf and parsed["received_spf"]:
        spf = _first(rf"^\s*({RESULT_WORDS})", parsed["received_spf"][0])
        if spf:
            notes.append("SPF result taken from the Received-SPF header.")

    if not dkim_domain and parsed["dkim_signatures"]:
        dkim_domain = _first(r"\bd=([\w.-]+)", parsed["dkim_signatures"][0])

    if not parsed["authentication_results"]:
        notes.append("No Authentication-Results header found. The receiving server did not record "
                     "SPF/DKIM/DMARC checks, so authenticity can't be confirmed from the headers.")

    return {
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "dkim_domain": dkim_domain,
        "spf_domain": spf_domain,
        "notes": notes,
    }
