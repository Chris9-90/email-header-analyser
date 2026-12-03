"""Parse raw email headers into a structured form for forensic analysis."""

import email
import ipaddress
import re
from datetime import timezone
from email import policy
from email.header import decode_header, make_header
from email.utils import getaddresses, parsedate_to_datetime

# IPv4 or IPv6 inside [brackets] or (parentheses), e.g. "[203.0.113.5]"
IP_IN_BRACKETS = re.compile(r"[\[(]\s*(?:IPv6:)?([0-9a-fA-F:.]+)\s*[\])]")
BARE_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _clean_ip(candidate):
    """Return a valid IP string, or None."""
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def is_public_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global


def find_ips(text):
    """Find all valid IP addresses in a piece of header text, in order."""
    found = []
    for match in IP_IN_BRACKETS.findall(text) + BARE_IPV4.findall(text):
        ip = _clean_ip(match)
        if ip and ip not in found:
            found.append(ip)
    return found


def domain_of(address):
    """Extract the domain part of an email address (lowercased)."""
    if not address or "@" not in address:
        return None
    return address.rsplit("@", 1)[1].strip(" >").lower()


def base_domain(domain):
    """Rough organisational domain: last two labels (mail.google.com -> google.com).

    Handles common two-part suffixes like co.zm, co.uk, ac.zm.
    """
    if not domain:
        return None
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "ac", "gov", "org", "com", "net", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def decode_text(value):
    """Decode RFC 2047 encoded words (=?utf-8?q?...?=) and unfold line breaks."""
    if value is None:
        return None
    text = str(value)
    try:
        text = str(make_header(decode_header(text)))
    except (LookupError, ValueError, UnicodeDecodeError, AssertionError):
        pass
    return " ".join(text.split())


def _parse_date(value):
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, IndexError):
        return None
    # Dates without a time zone are treated as UTC so all hops can be compared
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def parse_received(header):
    """Break one Received header into its parts."""
    text = " ".join(str(header).split())  # unfold whitespace
    date_part = text.rsplit(";", 1)[1] if ";" in text else ""
    body = text.rsplit(";", 1)[0] if ";" in text else text

    def clause(keyword):
        m = re.search(rf"\b{keyword}\s+(.+?)(?=\s+\b(?:from|by|via|with|id|for)\b\s|$)", body, re.I)
        return m.group(1).strip() if m else None

    from_clause = clause("from")
    by_clause = clause("by")
    # "from HELO-name (rDNS [real-ip])": the text in parentheses is what the receiving
    # server actually observed; the HELO name before it is chosen by the sender and can lie.
    from_ips = []
    if from_clause:
        observed = " ".join(re.findall(r"\(([^()]*)\)", from_clause))
        from_ips = find_ips(observed) or find_ips(from_clause)
        public = [ip for ip in from_ips if is_public_ip(ip)]
        from_ips = public + [ip for ip in from_ips if ip not in public]

    return {
        "raw": text,
        "from_host": from_clause.split()[0] if from_clause else None,
        "from_clause": from_clause,
        "from_ip": from_ips[0] if from_ips else None,
        "by_host": by_clause.split()[0] if by_clause else None,
        "protocol": clause("with").split()[0] if clause("with") else None,
        "timestamp": _parse_date(date_part) if date_part else None,
    }


ANGLE_ADDR = re.compile(r"<\s*([^<>\s]*)\s*>\s*$")


def _address(msg, name):
    """Return (address, display_name). Robust to messy real-world headers such as
    'Bank check phishing@pot <x@y.com>' that confuse the standard parser."""
    value = msg.get(name)
    if not value:
        return None, None
    raw = " ".join(str(value).split())
    m = ANGLE_ADDR.search(raw)
    if m:  # "Display Name <address>": trust what's inside the final angle brackets
        addr = m.group(1) or None
        display = decode_text(raw[:m.start()].strip().strip('"').strip()) or None
        return (addr if addr and "@" in addr else None), display
    addrs = getaddresses([raw])
    if addrs and "@" in (addrs[0][1] or ""):
        return addrs[0][1], decode_text(addrs[0][0]) or None
    return None, decode_text(raw)


def parse_headers(raw):
    """Parse a block of raw headers. Returns a dict describing the message."""
    raw = raw.replace("\r\n", "\n").strip("\n")
    # Stop at the first blank line in case the body was pasted too
    raw = raw.split("\n\n", 1)[0] + "\n\n"
    msg = email.message_from_string(raw, policy=policy.compat32)

    received_raw = msg.get_all("Received") or []
    # Headers are added top-down by each server, so the LAST one is the first hop.
    hops = [parse_received(h) for h in reversed(received_raw)]
    for i, hop in enumerate(hops):
        hop["number"] = i + 1
        prev = hops[i - 1]["timestamp"] if i > 0 else None
        if prev and hop["timestamp"]:
            hop["delay_seconds"] = (hop["timestamp"] - prev).total_seconds()
        else:
            hop["delay_seconds"] = None
        hop["from_ip_public"] = bool(hop["from_ip"] and is_public_ip(hop["from_ip"]))

    from_addr, from_display = _address(msg, "From")
    reply_addr, _ = _address(msg, "Reply-To")
    return_path, _ = _address(msg, "Return-Path")

    x_orig = msg.get("X-Originating-IP") or msg.get("X-Sender-IP")
    x_orig_ip = None
    if x_orig:
        ips = find_ips(str(x_orig)) or [str(x_orig).strip(" []")]
        x_orig_ip = _clean_ip(ips[0]) if ips else None

    # Best guess at the sender's real IP: X-Originating-IP, else the first public hop.
    origin_ip = x_orig_ip
    if not origin_ip:
        for hop in hops:
            if hop["from_ip_public"]:
                origin_ip = hop["from_ip"]
                break

    message_id = (msg.get("Message-ID") or "").strip()
    mid_domain = None
    m = re.search(r"@([^>\s]+)", message_id)
    if m:
        mid_domain = m.group(1).lower()

    return {
        "subject": decode_text(msg.get("Subject")),
        "date": msg.get("Date"),
        "from_address": from_addr,
        "from_display": from_display,
        "from_domain": domain_of(from_addr),
        "reply_to": reply_addr,
        "reply_to_domain": domain_of(reply_addr),
        "return_path": return_path,
        "return_path_domain": domain_of(return_path),
        "to": msg.get("To"),
        "message_id": message_id or None,
        "message_id_domain": mid_domain,
        "x_originating_ip": x_orig_ip,
        "origin_ip": origin_ip,
        "authentication_results": [str(h) for h in (msg.get_all("Authentication-Results") or [])],
        "received_spf": [str(h) for h in (msg.get_all("Received-SPF") or [])],
        "dkim_signatures": [str(h) for h in (msg.get_all("DKIM-Signature") or [])],
        "hops": hops,
        "header_count": len(msg.keys()),
        "all_headers": [(k, str(v)) for k, v in msg.items()],
    }
