"""Analyse the body of a full email: links, attachments and pressure language."""

import email
import html as htmllib
import re
from email import policy

from .attachments import inspect_attachment
from .links import analyse_links
from .phrases import find_pressure_phrases

def has_body(raw):
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    text = text.replace("\r\n", "\n").lstrip("\n")
    return "\n\n" in text and bool(text.split("\n\n", 1)[1].strip())


def _html_to_text(html):
    html = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    text = htmllib.unescape(re.sub(r"<[^>]+>", " ", html))  # &eacute; -> é
    return " ".join(text.split())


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

    visible = " ".join(text_parts + [_html_to_text(h) for h in html_parts] + [subject or ""])
    pressure = find_pressure_phrases(visible)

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
