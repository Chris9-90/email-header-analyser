import io
from pathlib import Path

import pytest

import app as webapp
from analyser import analyse
from analyser.auth import check_authentication
from analyser.parser import parse_headers
from analyser.scoring import score
from cases import CaseStore, sha256_of
from pdf_report import build_pdf

SAMPLES = Path(__file__).parent.parent / "samples"
PHISH = (SAMPLES / "phishing.txt").read_text()
LEGIT = (SAMPLES / "legitimate.txt").read_text()



# ---------- DNS scoring ----------

def _score_with_dns(dns_info, raw=LEGIT):
    parsed = parse_headers(raw)
    return score(parsed, check_authentication(parsed), {}, dns_info)


def test_nonexistent_domain_flagged():
    r = _score_with_dns({"domain": "github.com", "exists": False, "mx": [], "spf": None,
                         "dmarc": None, "dmarc_policy": None, "error": None})
    assert "Sender domain does not exist" in {f["title"] for f in r["findings"]}


def test_domain_without_mx_spf_dmarc_flagged():
    r = _score_with_dns({"domain": "github.com", "exists": True, "mx": [], "spf": None,
                         "dmarc": None, "dmarc_policy": None, "error": None})
    titles = {f["title"] for f in r["findings"]}
    assert {"Sender domain can't receive email", "Sender domain publishes no SPF record",
            "Sender domain has no DMARC policy"} <= titles


def test_healthy_domain_adds_nothing():
    r = _score_with_dns({"domain": "github.com", "exists": True, "mx": [(10, "mx.github.com")],
                         "spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject", "dmarc_policy": "reject",
                         "error": None})
    assert r["score"] == 0


def test_dns_error_is_ignored_in_score():
    r = _score_with_dns({"domain": "github.com", "exists": None, "mx": [], "spf": None,
                         "dmarc": None, "dmarc_policy": None, "error": "offline"})
    assert r["score"] == 0


# ---------- Case store ----------

def test_case_store_roundtrip(tmp_path):
    s = CaseStore(str(tmp_path / "c.db"))
    result = analyse(PHISH, do_ip_lookup=False, do_dns=False)
    cid = s.create(result, PHISH, PHISH.encode(), investigator="Rajab")
    case = s.get(cid)
    assert case["case_ref"].startswith("EHA-") and case["case_ref"].endswith("0001")
    assert case["sha256"] == sha256_of(PHISH)
    assert case["integrity_ok"]
    assert case["result"]["parsed"]["hops"][0]["timestamp"].year == 2026  # datetimes restored
    s.update_notes(cid, "Reported to bank", "Rajab")
    case = s.get(cid)
    assert case["notes"] == "Reported to bank"
    assert len(case["audit"]) == 2
    assert s.list("zanaco")[0]["id"] == cid
    assert s.list("nothing-matches") == []


def test_pdf_builds():
    s_result = analyse(PHISH, do_ip_lookup=False, do_dns=False)
    case = {"case_ref": "EHA-2026-0001", "created_at": "now", "investigator": "Rajab", "source": "pasted",
            "sha256": sha256_of(PHISH), "integrity_ok": True, "notes": "Notes — with “unicode” ✓",
            "raw_headers": PHISH, "result": s_result,
            "audit": [{"at": "now", "by_whom": "Rajab", "action": "Case created"}]}
    pdf = build_pdf(case)
    assert pdf[:4] == b"%PDF" and len(pdf) > 2000


# ---------- Web flow ----------

def test_paste_creates_case_and_pdf(client):
    r = client.post("/analyse", data={"headers": PHISH, "investigator": "Rajab"})
    assert r.status_code == 302 and "/cases/1" in r.headers["Location"]
    page = client.get("/cases/1").get_data(as_text=True)
    assert "EHA-" in page and "Likely spoofed" in page and "integrity ok" in page
    pdf = client.get("/cases/1/pdf")
    assert pdf.status_code == 200 and pdf.data[:4] == b"%PDF"
    assert "PDF report exported" in client.get("/cases/1").get_data(as_text=True)


def test_eml_upload_keeps_original_bytes(client):
    eml = (LEGIT + "\nHello, this is the body.\n").replace("\n", "\r\n").encode()
    r = client.post("/analyse", data={"eml_file": (io.BytesIO(eml), "github.eml")},
                    content_type="multipart/form-data")
    assert r.status_code == 302
    page = client.get("/cases/1").get_data(as_text=True)
    assert "github.eml" in page and sha256_of(eml) in page and "Low risk" in page
    assert "Hello, this is the body.</blockquote>" in page  # Week 3: shown in the body preview
    assert "this is the body" not in page.split("All headers")[1]  # but not mixed into the headers
    assert client.get("/cases/1/evidence").data == eml  # original returned byte-for-byte


def test_notes_search_delete(client):
    client.post("/analyse", data={"headers": PHISH})
    client.post("/cases/1/notes", data={"notes": "Bank informed", "by_whom": "Rajab"})
    assert "Bank informed" in client.get("/cases/1").get_data(as_text=True)
    assert "EHA-" in client.get("/cases?q=zanaco").get_data(as_text=True)
    client.post("/cases/1/delete")
    assert client.get("/cases/1").status_code == 404


def test_empty_submission_rejected(client):
    assert client.post("/analyse", data={"headers": "  "}).status_code == 400


def test_dns_control_check_failure_skips_results(monkeypatch):
    import dns.resolver
    from analyser import dnscheck

    def fake_resolve(self, name, rtype):
        raise dns.resolver.NoAnswer()
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    d = dnscheck.check_domain("example.com")
    assert d["error"] and "control lookup" in d["error"]
    assert d["exists"] is None
