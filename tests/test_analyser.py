from pathlib import Path

from analyser import analyse
from analyser.parser import base_domain, parse_received

SAMPLES = Path(__file__).parent.parent / "samples"


def load(name):
    return (SAMPLES / f"{name}.txt").read_text()


def test_legitimate_is_low_risk():
    r = analyse(load("legitimate"), do_ip_lookup=False, do_dns=False)
    assert r["auth"]["spf"] == "pass"
    assert r["auth"]["dkim"] == "pass"
    assert r["auth"]["dmarc"] == "pass"
    assert r["risk"]["level"] == "low"
    assert r["parsed"]["origin_ip"] == "192.30.252.204"


def test_phishing_is_high_risk():
    r = analyse(load("phishing"), do_ip_lookup=False, do_dns=False)
    titles = {f["title"] for f in r["risk"]["findings"]}
    assert r["risk"]["level"] == "high"
    assert "SPF failed" in titles
    assert "DMARC failed" in titles
    assert "Reply-To differs from From" in titles
    assert "Display name impersonation" in titles
    assert r["parsed"]["origin_ip"] == "41.216.186.77"  # from X-Originating-IP


def test_hops_are_in_chronological_order():
    r = analyse(load("phishing"), do_ip_lookup=False, do_dns=False)
    hops = r["parsed"]["hops"]
    assert hops[0]["by_host"] == "mail.mailer-promo-xyz.ru"  # first hop = bottom header
    assert hops[-1]["by_host"] == "2002:a05:7300:1a2b:b0:12a:abcd:ef01"


def test_parse_received_fields():
    h = parse_received("from mail.example.com (mail.example.com [203.0.113.9]) by mx.test.com "
                       "with ESMTPS id abc; Tue, 01 Dec 2026 10:00:00 +0000")
    assert h["from_host"] == "mail.example.com"
    assert h["from_ip"] == "203.0.113.9"
    assert h["by_host"] == "mx.test.com"
    assert h["protocol"] == "ESMTPS"
    assert h["timestamp"].year == 2026


def test_observed_ip_beats_helo_claim():
    h = parse_received("from [192.168.1.15] (unknown [41.216.186.77]) by mail.x.ru with ESMTPSA id 1; "
                       "Wed, 02 Dec 2026 11:22:38 +0000")
    assert h["from_ip"] == "41.216.186.77"


def test_base_domain():
    assert base_domain("mail.google.com") == "google.com"
    assert base_domain("secure.zanaco.co.zm") == "zanaco.co.zm"


def test_garbage_input_does_not_crash():
    r = analyse("this is not an email header", do_ip_lookup=False, do_dns=False)
    assert r["risk"]["score"] >= 0
