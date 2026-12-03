"""Regression tests for problems found while evaluating on real phishing emails (docs/EVALUATION.md)."""

from analyser import analyse
from analyser.links import analyse_link
from analyser.parser import parse_headers


def test_at_sign_in_display_name():
    p = parse_headers("From: Bank check phishing@pot <jamie@utilisez86.onmicrosoft.com>\nSubject: x\n")
    assert p["from_address"] == "jamie@utilisez86.onmicrosoft.com"
    assert p["from_display"] == "Bank check phishing@pot"


def test_folded_encoded_display_name():
    p = parse_headers("From: =?utf-8?q?Notifica=C3=A7=C3=A3o?= do CPF\n <regularizar@example.net>\nSubject: x\n")
    assert p["from_address"] == "regularizar@example.net"
    assert p["from_display"] == "Notificação do CPF"


def test_empty_angle_address():
    p = parse_headers('From: "Facebook" <>\nSubject: x\n')
    assert p["from_address"] is None and p["from_display"] == "Facebook"


def test_encoded_subject_is_decoded():
    p = parse_headers("Subject: =?UTF-8?B?VXJnZW50OiB2ZXJpZnkgeW91ciBhY2NvdW50?=\n")
    assert p["subject"] == "Urgent: verify your account"


def test_mixed_timezone_dates_do_not_crash():
    raw = ("Received: from a (a [203.0.113.1]) by b with SMTP id 1; Tue, 01 Dec 2026 10:00:00\n"
           "Received: from c (c [203.0.113.2]) by a with SMTP id 2; Tue, 01 Dec 2026 09:59:00 +0000\n"
           "Subject: x\n")
    r = analyse(raw, do_ip_lookup=False, do_dns=False)
    assert r["parsed"]["hops"][1]["delay_seconds"] == 60


def test_free_tenant_and_brand_display_name():
    r = analyse('From: "Facebook Security" <alert@totaliuyt03.onmicrosoft.com>\nSubject: hi\n',
                do_ip_lookup=False, do_dns=False)
    titles = {f["title"] for f in r["risk"]["findings"]}
    assert "Sent from a free Microsoft 365 trial domain" in titles
    assert "Brand name in display name" in titles


def test_real_brand_sender_not_flagged_for_display_name():
    r = analyse('From: "GitHub" <noreply@github.com>\nSubject: hi\n', do_ip_lookup=False, do_dns=False)
    assert "Brand name in display name" not in {f["title"] for f in r["risk"]["findings"]}


def test_abused_hosting_link():
    link = analyse_link("https://login-zm.web.app/verify", "Verify")
    assert any("free hosting" in f["message"] for f in link["flags"])
