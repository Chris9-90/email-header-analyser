"""Live DNS checks of the sender's domain: does it exist, receive mail, and publish SPF/DMARC?

These checks look at the domain's *current* DNS records, which complements the
SPF/DKIM/DMARC results the receiving server recorded at delivery time.
"""

import dns.exception
import dns.resolver

from .parser import base_domain

CONTROL_DOMAIN = "gmail.com"


def _txt(resolver, name):
    answers = resolver.resolve(name, "TXT")
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]


def check_domain(domain, timeout=4.0):
    """Return a dict describing the domain's mail-related DNS records.

    Keys: domain, exists, mx, spf, dmarc, dmarc_policy, error
    exists is True/False, or None when DNS couldn't be reached.
    """
    result = {"domain": domain, "exists": None, "mx": [], "spf": None,
              "dmarc": None, "dmarc_policy": None, "error": None}
    if not domain:
        result["error"] = "No sender domain to check."
        return result

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout

    # Control check: a domain known to have MX records must resolve, otherwise the
    # network's DNS is filtered/broken and "missing record" results would be false alarms.
    try:
        resolver.resolve(CONTROL_DOMAIN, "MX")
    except dns.exception.DNSException as exc:
        result["error"] = (f"DNS check skipped: control lookup of {CONTROL_DOMAIN} failed "
                           f"({exc.__class__.__name__}). The network may be offline or filtering DNS.")
        return result

    # MX records (and whether the domain exists at all)
    try:
        answers = resolver.resolve(domain, "MX")
        result["mx"] = sorted((r.preference, str(r.exchange).rstrip(".")) for r in answers)
        result["exists"] = True
    except dns.resolver.NXDOMAIN:
        result["exists"] = False
        return result
    except dns.resolver.NoAnswer:
        result["exists"] = True  # domain exists but has no MX
    except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.resolver.NoResolverConfiguration) as exc:
        result["error"] = f"DNS lookup unavailable ({exc.__class__.__name__}). Check your internet connection."
        return result

    # SPF lives in a TXT record on the domain itself
    try:
        spf = [t for t in _txt(resolver, domain) if t.lower().startswith("v=spf1")]
        result["spf"] = spf[0] if spf else None
    except dns.exception.DNSException:
        pass

    # DMARC lives at _dmarc.<domain>, falling back to the organisational domain
    for name in dict.fromkeys([domain, base_domain(domain)]):
        try:
            dmarc = [t for t in _txt(resolver, f"_dmarc.{name}") if t.lower().startswith("v=dmarc1")]
        except dns.exception.DNSException:
            continue
        if dmarc:
            result["dmarc"] = dmarc[0]
            for tag in dmarc[0].split(";"):
                key, _, value = tag.strip().partition("=")
                if key.lower() == "p":
                    result["dmarc_policy"] = value.strip().lower()
            break

    return result
