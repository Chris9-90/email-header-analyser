"""Email Header Analyser: forensic analysis of emails (headers + body)."""

from .auth import check_authentication
from .content import analyse_content, has_body
from .dnscheck import check_domain
from .iplookup import lookup_ips
from .parser import parse_headers
from .scoring import score


def analyse(raw, do_ip_lookup=True, do_dns=True):
    """raw: headers only, or a full email (str or bytes) including body and attachments."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    parsed = parse_headers(text)
    auth = check_authentication(parsed)

    ip_info, ip_error = {}, None
    if do_ip_lookup:
        ips = [h["from_ip"] for h in parsed["hops"]] + [parsed["x_originating_ip"]]
        ip_info, ip_error = lookup_ips(ips)

    dns_info = check_domain(parsed["from_domain"]) if do_dns else None
    content = analyse_content(raw, parsed["from_domain"], parsed["subject"]) if has_body(raw) else None

    risk = score(parsed, auth, ip_info, dns_info, content)
    return {"parsed": parsed, "auth": auth, "ip_info": ip_info, "ip_error": ip_error,
            "dns": dns_info, "content": content, "risk": risk}
