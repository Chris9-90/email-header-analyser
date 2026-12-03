import io
import zipfile
from pathlib import Path

import pytest

import app as webapp
from analyser import analyse
from analyser.attachments import inspect_attachment
from analyser.content import has_body
from analyser.links import analyse_link, check_lookalike, extract_links

SAMPLES = Path(__file__).parent.parent / "samples"
FULL = (SAMPLES / "phishing-full.eml").read_bytes()



def messages(link):
    return " ".join(f["message"] for f in link["flags"])


# ---------- Links ----------

@pytest.mark.parametrize("domain,kind", [
    ("zanac0.co.zm", "lookalike"),
    ("paypa1.com", "lookalike"),
    ("micros0ft.com", "lookalike"),
    ("zanaco.co.zm.account-verify.xyz", "brand-in-domain"),
    ("zanaco-secure-login.com", "brand-in-domain"),
])
def test_lookalikes_detected(domain, kind):
    assert check_lookalike(domain)[0] == kind


@pytest.mark.parametrize("domain", ["www.zanaco.co.zm", "mail.google.com", "airtable.com",
                                    "lh3.googleusercontent.com", "github.com", "example.org"])
def test_legit_domains_not_flagged(domain):
    assert check_lookalike(domain) is None


def test_link_text_mismatch():
    link = analyse_link("http://evil.example/login", "https://www.zanaco.co.zm/login")
    assert "Link text shows 'www.zanaco.co.zm'" in messages(link)


def test_ip_shortener_and_at_tricks():
    assert "raw IP address" in messages(analyse_link("http://41.216.186.77/x", ""))
    assert "shortener" in messages(analyse_link("https://bit.ly/abc", ""))
    assert "'@'" in messages(analyse_link("https://www.zanaco.co.zm@evil.example/", ""))


def test_extract_links_from_html_and_text():
    found = extract_links(["see https://a.example/x."], ['<a href="https://b.example">Click <b>here</b></a>'])
    assert ("https://b.example", "Click here") in found
    assert ("https://a.example/x", "") in found


# ---------- Attachments ----------

def test_double_extension_exe():
    a = inspect_attachment("invoice.pdf.exe", "application/pdf", b"MZ" + b"\0" * 100)
    msgs = " ".join(f["message"] for f in a["flags"])
    assert a["real_type"].startswith("Windows executable")
    assert "Double extension" in msgs and "labels it as application/pdf" in msgs


def test_disguised_exe_with_pdf_name():
    a = inspect_attachment("invoice.pdf", "application/pdf", b"MZ" + b"\0" * 100)
    assert any("content is a Windows executable" in f["message"] for f in a["flags"])


def test_real_pdf_is_clean():
    a = inspect_attachment("report.pdf", "application/pdf", b"%PDF-1.7\n...")
    assert a["flags"] == [] and a["real_type"] == "PDF document"


def test_zip_with_exe_inside():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", "hi")
        z.writestr("payment.scr", "MZ")
    a = inspect_attachment("docs.zip", "application/zip", buf.getvalue())
    assert "payment.scr" in a["contents"]
    assert any("risky files" in f["message"] for f in a["flags"])


# ---------- Full email ----------

def test_full_phishing_email():
    r = analyse(FULL, do_ip_lookup=False, do_dns=False)
    c = r["content"]
    titles = {f["title"] for f in r["risk"]["findings"]}
    assert len(c["attachments"]) == 2
    assert {"Dangerous attachments", "Deceptive links in the body", "Pressure / urgency language"} <= titles
    hosts = {l["host"] for l in c["links"]}
    assert {"zanac0.co.zm", "zanaco.co.zm.account-verify.xyz", "bit.ly", "41.216.186.77"} <= hosts
    privacy = next(l for l in c["links"] if l["text"] == "Privacy policy")
    assert privacy["flags"] == []  # the genuine bank link is not flagged


def test_headers_only_has_no_content():
    r = analyse((SAMPLES / "phishing.txt").read_text(), do_ip_lookup=False, do_dns=False)
    assert r["content"] is None
    assert not has_body("Subject: hi\n\n   \n")


def test_upload_full_eml_and_pdf(client):
    r = client.post("/analyse", data={"eml_file": (io.BytesIO(FULL), "phish.eml")},
                    content_type="multipart/form-data")
    assert r.status_code == 302
    page = client.get("/cases/1").get_data(as_text=True)
    assert "ZANACO_Statement_Dec2026.pdf.exe" in page and "virustotal.com/gui/file/" in page
    assert "zanaco.co.zm.account-verify.xyz" in page
    pdf = client.get("/cases/1/pdf")
    assert pdf.data[:4] == b"%PDF"


def test_pasted_full_source_also_analyses_body(client):
    client.post("/analyse", data={"headers": FULL.decode()})
    assert "Account_Verification_Form.docm" in client.get("/cases/1").get_data(as_text=True)
