"""Extract links from an email body and flag deceptive or suspicious ones."""

import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

from .parser import base_domain

# Brands commonly impersonated, including Zambian banks and mobile-money providers.
PROTECTED_DOMAINS = [
    "zanaco.co.zm", "absa.co.zm", "stanbicbank.co.zm", "fnbzambia.co.zm", "atlasmarabank.com",
    "airtel.co.zm", "mtn.zm", "zamtel.zm", "zra.org.zm",
    "paypal.com", "google.com", "gmail.com", "microsoft.com", "outlook.com", "office.com",
    "apple.com", "icloud.com", "facebook.com", "instagram.com", "whatsapp.com",
    "amazon.com", "netflix.com", "dhl.com", "fedex.com", "linkedin.com", "github.com",
]
# Legitimate service domains that contain a brand name (avoid false alarms)
ALLOWED_RELATED = {"googleapis.com", "googleusercontent.com", "gstatic.com", "googlemail.com",
                   "microsoftonline.com", "office365.com", "live.com", "sharepoint.com", "fbcdn.net",
                   "githubusercontent.com", "githubassets.com", "amazonaws.com", "amazonses.com",
                   "apple-dns.net", "paypalobjects.com", "linkedin-ei.com", "whatsapp.net", "cdninstagram.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
              "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id"}
RISKY_TLDS = {"xyz", "top", "zip", "mov", "click", "country", "gq", "tk", "ml", "cf", "ga",
              "work", "support", "rest", "cam", "icu"}
# Free hosting / form / file-sharing services that are heavily abused for phishing pages
ABUSED_HOSTS = {"firebasestorage.googleapis.com", "web.app", "firebaseapp.com", "pages.dev", "workers.dev",
                "r2.dev", "ipfs.io", "dweb.link", "glitch.me", "ngrok.io", "ngrok-free.app", "000webhostapp.com",
                "weebly.com", "wixsite.com", "blogspot.com", "sites.google.com", "forms.gle", "github.io",
                "netlify.app", "vercel.app", "onrender.com", "herokuapp.com", "translate.goog",
                "storage.googleapis.com", "amazonaws.com", "azurewebsites.net", "web.core.windows.net",
                "sharepoint.com", "my.canva.site", "jotform.com", "typeform.com", "formspree.io"}
URL_IN_TEXT = re.compile(r"""\b(?:https?://|www\.)[^\s<>"')\]]+""", re.I)
DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.I)
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})


class _LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


def _levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _brand_label(domain):
    """'zanaco.co.zm' -> 'zanaco', 'paypal.com' -> 'paypal'."""
    return base_domain(domain).split(".")[0]


def brand_in_name(display_name, sender_domain):
    """If a display name mentions a protected brand the sender doesn't belong to, return that brand."""
    if not display_name:
        return None
    words = set(re.findall(r"[a-z0-9]+", display_name.lower()))
    org = base_domain(sender_domain) if sender_domain else ""
    for brand in PROTECTED_DOMAINS:
        label = _brand_label(brand)
        if len(label) >= 4 and label in words and org != brand and org not in ALLOWED_RELATED:
            return brand
    return None


def check_lookalike(domain):
    """Return (kind, brand) if the domain imitates a protected brand, else None."""
    if not domain:
        return None
    domain = domain.lower()
    org = base_domain(domain)
    if org in PROTECTED_DOMAINS or org in ALLOWED_RELATED:
        return None
    org_label = org.split(".")[0]
    normalised = org_label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    for brand in PROTECTED_DOMAINS:
        label = _brand_label(brand)
        if len(label) < 4:
            continue
        max_typos = 1 if len(label) < 8 else 2
        if normalised == label or (len(label) >= 5 and org_label != label
                                   and _levenshtein(org_label, label) <= max_typos):
            return ("lookalike", brand)
        if label in domain.replace(org, "") or label in org_label:
            return ("brand-in-domain", brand)
    return None


def _host(url):
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        parsed = urlparse(url)
        return parsed, (parsed.hostname or "").lower()
    except ValueError:
        return None, ""


def analyse_link(url, text, sender_domain=None):
    parsed, host = _host(url)
    flags = []

    def flag(severity, msg):
        flags.append({"severity": severity, "message": msg})

    if not parsed or parsed.scheme not in ("http", "https", ""):
        scheme = parsed.scheme if parsed else "?"
        if scheme in ("javascript", "data", "vbscript"):
            flag("high", f"Uses a {scheme}: link, which can run code or hide content.")
        return {"url": url, "text": text, "host": host, "flags": flags, "skip": scheme in ("mailto", "tel", "cid")}

    try:
        ipaddress.ip_address(host.strip("[]"))
        flag("high", "Points to a raw IP address instead of a domain name.")
    except ValueError:
        pass

    if "@" in (parsed.netloc or ""):
        flag("high", "Contains '@' in the address, which hides the real destination.")
    if host.startswith("xn--") or ".xn--" in host:
        flag("medium", "Punycode domain that can imitate real characters.")
    if base_domain(host) in SHORTENERS or host in SHORTENERS:
        flag("medium", "URL shortener hides the real destination.")
    if any(host == h or host.endswith("." + h) for h in ABUSED_HOSTS):
        flag("medium", f"Hosted on {host}, a free hosting/sharing service often abused for fake login pages.")
    if host.rsplit(".", 1)[-1] in RISKY_TLDS:
        flag("low", f"Uses the .{host.rsplit('.', 1)[-1]} ending, which is common in abuse.")
    if parsed.scheme == "http":
        flag("low", "Not encrypted (http instead of https).")
    if len(url) > 200:
        flag("low", "Unusually long URL.")

    look = check_lookalike(host)
    if look:
        kind, brand = look
        if kind == "lookalike":
            flag("high", f"Lookalike of {brand}: the domain is spelled to resemble it.")
        else:
            flag("high", f"Uses the name '{_brand_label(brand)}' but isn't {brand}.")

    # Visible text claims a different destination than the real link
    shown = DOMAIN_IN_TEXT.findall(text or "")
    if shown:
        shown_dom = shown[0].lower()
        if base_domain(shown_dom) != base_domain(host) and host:
            flag("high", f"Link text shows '{shown_dom}' but actually goes to '{host}'.")

    return {"url": url, "text": text, "host": host, "flags": flags, "skip": False,
            "different_from_sender": bool(sender_domain and host and base_domain(host) != base_domain(sender_domain))}


def extract_links(text_parts, html_parts):
    """Return a list of (url, visible_text) pairs, de-duplicated."""
    found = []
    for html in html_parts:
        collector = _LinkCollector()
        try:
            collector.feed(html)
        except Exception:  # malformed HTML shouldn't stop the analysis
            pass
        found.extend(collector.links)
    for text in text_parts:
        found.extend((u.rstrip(".,;:!"), "") for u in URL_IN_TEXT.findall(text))
    seen, unique = set(), []
    for url, text in found:
        if (url, text) not in seen:
            seen.add((url, text))
            unique.append((url, text))
    return unique


def analyse_links(text_parts, html_parts, sender_domain=None):
    results = [analyse_link(u, t, sender_domain) for u, t in extract_links(text_parts, html_parts)]
    return [r for r in results if not r["skip"]]
