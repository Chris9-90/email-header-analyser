"""Generate a printable forensic PDF report for a case using fpdf2."""

from fpdf import FPDF

COLORS = {"high": (220, 38, 38), "medium": (217, 119, 6), "low": (22, 163, 74)}


def _t(text):
    """Core PDF fonts only support Latin-1; replace anything else."""
    if text is None:
        return "-"
    text = str(text).replace("—", "-").replace("–", "-").replace("→", "->")
    text = text.replace("‘", "'").replace("’", "'").replace("“", '"').replace("”", '"')
    return text.encode("latin-1", "replace").decode("latin-1")


class ReportPDF(FPDF):
    case_ref = ""

    def header(self):
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(100, 100, 100)
        self.cell(0, 6, _t(f"Email Header Analyser - Forensic Report - {self.case_ref}"), align="L")
        self.cell(0, 6, "CONFIDENTIAL", align="R", new_x="LMARGIN", new_y="NEXT")
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(4)

    def footer(self):
        self.set_y(-14)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 8, f"Page {self.page_no()}/{{nb}}", align="C")

    def section(self, title):
        self.ln(3)
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(30, 41, 59)
        self.cell(0, 8, _t(title), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(203, 213, 225)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(2)
        self.set_text_color(0, 0, 0)

    def kv(self, rows, key_w=42):
        for key, value in rows:
            self.set_font("Helvetica", "B", 9)
            y = self.get_y()
            self.multi_cell(key_w, 5.5, _t(key), new_x="RIGHT", new_y="TOP", align="L")
            self.set_font("Helvetica", "", 9)
            self.multi_cell(0, 5.5, _t(value), new_x="LMARGIN", new_y="NEXT", align="L")
            self.set_y(max(self.get_y(), y + 5.5))


def build_pdf(case):
    r = case["result"]
    p, a, risk = r["parsed"], r["auth"], r["risk"]

    pdf = ReportPDF(format="A4")
    pdf.case_ref = case["case_ref"]
    pdf.set_auto_page_break(True, margin=18)
    pdf.set_title(f"Forensic report {case['case_ref']}")
    pdf.add_page()

    # Title + verdict
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, _t(f"Case {case['case_ref']}"), new_x="LMARGIN", new_y="NEXT")
    color = COLORS[risk["level"]]
    pdf.set_fill_color(*color)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 11, _t(f"  Risk score {risk['score']}/100 - {risk['verdict']}"), fill=True,
             new_x="LMARGIN", new_y="NEXT", align="L")
    pdf.set_text_color(0, 0, 0)
    pdf.ln(2)

    pdf.section("Case information")
    pdf.kv([
        ("Case reference", case["case_ref"]),
        ("Created", case["created_at"]),
        ("Investigator", case["investigator"] or "-"),
        ("Evidence source", case["source"]),
        ("Evidence SHA-256", case["sha256"]),
        ("Integrity check", "PASS - evidence unchanged since analysis" if case["integrity_ok"]
         else "FAIL - stored evidence does not match its hash"),
    ])

    pdf.section("Message summary")
    origin = p["origin_ip"] or "not found"
    info = r["ip_info"].get(p["origin_ip"]) if p["origin_ip"] else None
    if info and not info.get("private"):
        origin += f"  ({info.get('city')}, {info.get('country')} - {info.get('isp')})"
    pdf.kv([
        ("Subject", p["subject"]),
        ("From", f'"{p["from_display"]}" <{p["from_address"]}>' if p["from_display"] else p["from_address"]),
        ("Reply-To", p["reply_to"]),
        ("Return-Path", p["return_path"]),
        ("To", p["to"]),
        ("Date", p["date"]),
        ("Message-ID", p["message_id"]),
        ("Origin IP", origin),
    ])

    pdf.section("Findings")
    if not risk["findings"]:
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(0, 6, "No red flags found.", new_x="LMARGIN", new_y="NEXT")
    for f in risk["findings"]:
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*COLORS[f["severity"]])
        pdf.cell(20, 5.5, f["severity"].upper())
        pdf.set_text_color(0, 0, 0)
        pdf.cell(0, 5.5, _t(f"{f['title']}  (+{f['points']})"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_x(pdf.l_margin + 20)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, _t(f["detail"]), new_x="LMARGIN", new_y="NEXT", align="L")
        pdf.ln(1)

    pdf.section("Authentication (recorded by receiving server)")
    pdf.kv([("SPF", a["spf"] or "not recorded"), ("DKIM", a["dkim"] or "not recorded"),
            ("DMARC", a["dmarc"] or "not recorded"), ("DKIM domain", a["dkim_domain"]),
            ("SPF domain", a["spf_domain"])])

    d = r.get("dns")
    if d:
        pdf.section(f"Sender domain DNS ({d['domain']})")
        if d.get("error"):
            pdf.kv([("Status", d["error"])])
        else:
            pdf.kv([
                ("Domain exists", "Yes" if d["exists"] else "NO"),
                ("MX records", ", ".join(f"{h} ({pr})" for pr, h in d["mx"]) or "none"),
                ("SPF record", d["spf"] or "none"),
                ("DMARC record", d["dmarc"] or "none"),
            ])

    c = r.get("content")
    if c:
        if c["links"]:
            pdf.section(f"Links in the body ({len(c['links'])})")
            for link in c["links"]:
                pdf.set_font("Helvetica", "B", 8.5)
                pdf.multi_cell(0, 4.8, _t(f"Shown: {link['text'] or '(plain-text link)'}"),
                               new_x="LMARGIN", new_y="NEXT", align="L")
                pdf.set_font("Courier", "", 8)
                pdf.multi_cell(0, 4.5, _t(f"Goes to: {link['url']}"), new_x="LMARGIN", new_y="NEXT", align="L")
                pdf.set_font("Helvetica", "", 8.5)
                for f in link["flags"]:
                    pdf.set_text_color(*COLORS[f["severity"]])
                    pdf.set_x(pdf.l_margin + 4)
                    pdf.multi_cell(0, 4.5, _t(f"- {f['message']}"), new_x="LMARGIN", new_y="NEXT", align="L")
                pdf.set_text_color(0, 0, 0)
                pdf.ln(1.5)

        if c["attachments"]:
            pdf.section(f"Attachments ({len(c['attachments'])})")
            for att in c["attachments"]:
                pdf.set_font("Helvetica", "B", 9)
                pdf.multi_cell(0, 5.5, _t(f"{att['filename']}  ({att['size']} bytes)"),
                               new_x="LMARGIN", new_y="NEXT", align="L")
                pdf.kv([("Claimed type", att["declared_type"]), ("Real type", att["real_type"]),
                        ("SHA-256", att["sha256"]), ("MD5", att["md5"])]
                       + ([("Archive contents", ", ".join(att["contents"]))] if att["contents"] else []))
                pdf.set_font("Helvetica", "", 8.5)
                for f in att["flags"]:
                    pdf.set_text_color(*COLORS[f["severity"]])
                    pdf.multi_cell(0, 4.5, _t(f"- {f['message']}"), new_x="LMARGIN", new_y="NEXT", align="L")
                pdf.set_text_color(0, 0, 0)
                pdf.ln(2)

        if c["pressure_phrases"]:
            pdf.section("Pressure language found in the body")
            pdf.set_font("Helvetica", "", 9)
            pdf.multi_cell(0, 5, _t(", ".join(c["pressure_phrases"])), new_x="LMARGIN", new_y="NEXT", align="L")

    pdf.section(f"Email route ({len(p['hops'])} hops, earliest first)")
    for h in p["hops"]:
        pdf.set_font("Helvetica", "B", 9)
        pdf.multi_cell(0, 5.5, _t(f"Hop {h['number']}: {h['from_host'] or '?'} -> {h['by_host'] or '?'}"
                                  + (f"  [{h['protocol']}]" if h["protocol"] else "")),
                       new_x="LMARGIN", new_y="NEXT", align="L")
        pdf.set_font("Helvetica", "", 8.5)
        bits = []
        if h["from_ip"]:
            ip = r["ip_info"].get(h["from_ip"])
            loc = ""
            if ip and ip.get("private"):
                loc = " (private)"
            elif ip:
                loc = f" ({ip.get('city')}, {ip.get('country')} - {ip.get('isp')})"
            bits.append(f"IP {h['from_ip']}{loc}")
        if h["timestamp"]:
            bits.append(h["timestamp"].strftime("%d %b %Y %H:%M:%S %z"))
        if h["delay_seconds"] is not None:
            bits.append(f"delay {int(h['delay_seconds'])}s")
        pdf.set_x(pdf.l_margin + 5)
        pdf.multi_cell(0, 5, _t(" | ".join(bits) or "no details"), new_x="LMARGIN", new_y="NEXT", align="L")
        pdf.ln(1)

    if case["notes"]:
        pdf.section("Investigator notes")
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, _t(case["notes"]), new_x="LMARGIN", new_y="NEXT", align="L")

    pdf.section("Audit log")
    pdf.set_font("Helvetica", "", 8)
    for entry in case["audit"]:
        pdf.multi_cell(0, 4.5, _t(f"{entry['at']}  |  {entry['by_whom']}  |  {entry['action']}"),
                       new_x="LMARGIN", new_y="NEXT", align="L")

    pdf.add_page()
    pdf.section("Appendix: raw headers (evidence)")
    pdf.set_font("Courier", "", 7)
    pdf.multi_cell(0, 3.5, _t(case["raw_headers"]), new_x="LMARGIN", new_y="NEXT", align="L")

    return bytes(pdf.output())
