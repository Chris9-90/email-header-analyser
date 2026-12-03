# Email Header Analyser

A forensic web tool that analyses raw email headers. It traces the route an email took,
checks SPF/DKIM/DMARC, looks up where each IP is located, checks the sender domain's live
DNS records, and gives a risk score showing how likely the email is to be spoofed or phishing.

When the full email is provided (an uploaded `.eml`, or Gmail's complete *Show original* text),
it also analyses the **body**: every link (deceptive text, lookalike domains, IP links, shorteners)
and every attachment (real file type, double extensions, macros, archive contents, hashes).

Every analysis is saved as a **case** (e.g. `EHA-2026-0001`) with the original evidence,
its SHA-256 hash, investigator notes, an audit log (chain of custody) and a PDF report.

## Setup

```bash
python -m venv venv
venv\Scripts\activate          # Windows
source venv/bin/activate       # Mac/Linux
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. **The first time**, you're asked to create the admin account.
Then click a sample (**Phishing**, **Phishing-full** or **Legitimate**) and **Analyse & open case**.

More investigators: log in as admin → **Users**, or run `flask --app app create-user <username>`.

To put it online, see **[DEPLOY.md](DEPLOY.md)**. For accuracy testing, see **[docs/EVALUATION.md](docs/EVALUATION.md)**.
Cases are stored in `cases.db` (SQLite) next to `app.py`. Delete that file to start fresh.

Run the tests: `python -m pytest`

## Project structure

```
app.py                  Flask routes, login/CSRF/security headers, user admin, CLI
accounts.py             Investigator accounts (hashed passwords) + login lockout
evaluate.py             Accuracy evaluation over dataset/phishing and dataset/legitimate
render.yaml             Render deployment blueprint (see DEPLOY.md)
docs/                   Evaluation method and results (1,000 real phishing emails)
dataset/                Your labelled test emails
cases.py                SQLite case store: evidence + SHA-256, notes, audit log
pdf_report.py           Forensic PDF report (fpdf2)
analyser/
  parser.py             Splits headers, parses Received hops (bottom-up), extracts IPs & addresses
  auth.py               Reads SPF / DKIM / DMARC results from Authentication-Results
  iplookup.py           IP owner + geolocation via ip-api.com (free, no key)
  dnscheck.py           Live DNS: domain exists? MX, SPF and DMARC records (dnspython)
  content.py            Splits the body into text, HTML and attachments; finds pressure language
  links.py              Link extraction + checks (lookalikes, text/destination mismatch, IPs, shorteners)
  attachments.py        Attachment inspection: magic bytes, double extensions, macros, ZIP contents, hashes
tools/make_sample.py    Rebuilds samples/phishing-full.eml (harmless dummy attachments)
  phrases.py            Pressure and lure phrases by language
  scoring.py            Rule-based risk score with explanations
templates/              Jinja2 HTML pages (index, report)
static/style.css        Styling
samples/                Sample legitimate and phishing headers
tests/                  pytest tests
```

## How the risk score works

| Rule | Points |
|---|---|
| DMARC fail | 30 |
| SPF fail / softfail / none | 25 / 15 / 5 |
| DKIM fail / no signature | 20 / 10 |
| Reply-To domain differs from From | 20 |
| Display name shows a different email address | 20 |
| Punycode lookalike domain | 15 |
| Sender IP is a proxy/VPN | 15 |
| Brand name in display name ("Facebook" from an unrelated domain) | 20 |
| Sent from a free Microsoft 365 trial domain (*.onmicrosoft.com) | 10 |
| Sender domain does not exist (live DNS) | 25 |
| Sender domain has no MX records (live DNS) | 10 |
| Sender domain has no SPF / no DMARC record (live DNS) | 5 each |
| Dangerous attachment (double extension, executable, macros, disguised type) | 30 |
| Deceptive link (lookalike domain, text shows another site, IP address, '@' trick) | 25 |
| Suspicious link only (shortener, punycode) | 10 |
| Pressure / urgency language (3+ phrases like "suspended", "within 24 hours"; English, Portuguese, Spanish, French, German) | 10 |
| Return-Path domain differs from From | 10 |
| No Received headers | 10 |
| Message-ID from another domain | 5 |
| Hop timestamps go backwards | 5 |

0–19 = Low risk · 20–49 = Suspicious · 50+ = Likely spoofed / phishing

## Getting headers
- **Gmail:** open email → ⋮ → *Show original* → copy everything above the message body
- **Outlook:** File → Properties → *Internet headers*

## Forensic features
- **Evidence integrity:** the exact pasted text or uploaded `.eml` file is stored unchanged and
  hashed with SHA-256. Each time a case is opened the hash is recalculated ("integrity ok").
- **Audit log:** case creation, note edits, PDF exports and evidence downloads are logged with time and name.
- **DNS control check:** before trusting "missing record" results, the tool confirms it can see
  gmail.com's MX records. On a network that filters DNS the check is skipped instead of raising false alarms.

The **Cases** page shows totals by risk level, cases per week and the most common red flags.

## Evaluating accuracy

```bash
python evaluate.py              # uses dataset/phishing and dataset/legitimate
python evaluate.py --online     # include IP lookups and live DNS
```
Writes `results/results.md` (confusion matrix, accuracy, precision, recall, F1, false positive rate,
threshold comparison, misclassified emails) and `results/results.csv`.

On 1,000 real phishing emails from the public Phishing Pot collection, the tool flags **78.0%** as at
least *Suspicious* and **32.4%** as *Likely phishing* (offline). See docs/EVALUATION.md.

## Routes
| Route | Purpose |
|---|---|
| `GET/POST /setup` | First-run admin account (only while no accounts exist) |
| `GET/POST /login`, `POST /logout` | Investigator login / logout |
| `GET/POST /users` | Admin: list and add investigators |
| `GET /` | New analysis (paste or upload .eml) |
| `POST /analyse` | Analyse and create a case |
| `GET /cases?q=` | Case history with search |
| `GET /cases/<id>` | Case report |
| `POST /cases/<id>/notes` | Save investigator notes |
| `GET /cases/<id>/pdf` | Download PDF report |
| `GET /cases/<id>/evidence` | Download original evidence |
| `POST /cases/<id>/delete` | Delete case (admin only) |
| `POST /api/analyse` | JSON API, login required (not saved) |

## Safety
- Links are displayed as text and never opened or fetched.
- Attachments are inspected as bytes (hashes, first bytes, ZIP file list) and never opened, run or extracted to disk.
- The VirusTotal button only looks up the SHA-256 hash; no file is uploaded.
- `samples/phishing-full.eml` contains harmless dummies: a 512-byte file starting with "MZ" and a tiny ZIP with a
  placeholder `vbaProject.bin`. Antivirus may still warn about the `.pdf.exe` name. That warning is the point of the sample.

## Next steps (roadmap)
- Measure false positives on a set of real legitimate emails and pick the final threshold
- Persistent database (PostgreSQL) for a permanent online deployment
