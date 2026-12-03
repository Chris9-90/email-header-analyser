"""Analyse the body of a full email: links, attachments and pressure language."""

import email
import re
from email import policy

from .attachments import inspect_attachment
from .links import analyse_links

PRESSURE_PHRASES = [
    "urgent", "immediately", "within 24 hours", "within 48 hours", "suspended", "will be closed",
    "will be blocked", "verify your", "confirm your", "update your", "unusual activity",
    "unauthorised", "unauthorized", "final notice", "action required", "click here", "login",
    "log in", "password", "pin", "otp", "security alert", "limited time", "you have won", "refund",
    # Lures seen in real phishing/scam collections
    "free spins", "bonus", "claim", "withdraw", "reward", "prize", "winner", "congratulations",
    "bitcoin", "crypto", "wallet", "overdue", "unpaid", "payment failed", "gift card", "expire",
    "expired", "deactivated", "locked", "last chance", "act now",
]


def has_body(raw):
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    text = text.replace("\r\n", "\n").lstrip("\n")
    return "\n\n" in text and bool(text.split("\n\n", 1)[1].strip())


def _html_to_text(html):
    html = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    return " ".join(re.sub(r"<[^>]+>", " ", html).split())


def analyse_content(raw, sender_domain=None, subject=None):
    """raw: the full email (str or bytes). Returns links, attachments and language info."""
    if isinstance(raw, bytes):
        msg = email.message_from_bytes(raw, policy=policy.default)
    else:
        msg = email.message_from_string(raw, policy=policy.default)

    text_parts, html_parts, attachments, errors = [], [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()
        try:
            if filename or disposition == "attachment":
                data = part.get_payload(decode=True) or b""
                attachments.append(inspect_attachment(filename, ctype, data))
            elif ctype == "text/plain":
                text_parts.append(part.get_content())
            elif ctype == "text/html":
                html_parts.append(part.get_content())
        except (LookupError, ValueError, AssertionError) as exc:
            errors.append(f"Could not decode a {ctype} part ({exc.__class__.__name__}).")

    links = analyse_links(text_parts, html_parts, sender_domain)

    visible = " ".join(text_parts + [_html_to_text(h) for h in html_parts] + [subject or ""]).lower()
    pressure = [p for p in PRESSURE_PHRASES if re.search(rf"\b{re.escape(p)}\b", visible)]

    preview = " ".join((text_parts[0] if text_parts else _html_to_text(html_parts[0]) if html_parts else "").split())
    return {
        "has_text": bool(text_parts),
        "has_html": bool(html_parts),
        "preview": preview[:600],
        "links": links,
        "attachments": attachments,
        "pressure_phrases": pressure,
        "errors": errors,
    }
