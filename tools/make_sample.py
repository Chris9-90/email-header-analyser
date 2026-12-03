"""Builds samples/phishing-full.eml: a realistic phishing email for testing.

The attachments are HARMLESS dummies: the ".exe" is just the 2 letters "MZ" plus zeros,
and the ".docm" contains an empty placeholder named vbaProject.bin. Nothing can run.
"""
import io
import zipfile
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
headers = (ROOT / "samples" / "phishing.txt").read_text().replace("\r\n", "\n").split("\n\n")[0].strip()
keep = [l for l in headers.split("\n") if not l.lower().startswith(("mime-version:", "content-type:"))]

msg = EmailMessage()
msg.set_content("""Dear Valued Customer,

We detected unusual activity on your ZANACO account. Your account has been suspended.
To restore access you must verify your details immediately: http://zanac0.co.zm/verify
Failure to confirm your PIN within 24 hours will result in permanent closure.

ZANACO Security Team
""")
msg.add_alternative("""<html><body style="font-family:Arial">
<p>Dear Valued Customer,</p>
<p>We detected <b>unusual activity</b> on your ZANACO account. Your account has been <b>suspended</b>.</p>
<p>To restore access you must verify your details <b>immediately</b>:</p>
<p><a href="http://zanaco.co.zm.account-verify.xyz/login?id=8812">https://www.zanaco.co.zm/secure-login</a></p>
<p>Or use our mobile link: <a href="https://bit.ly/3zNco9x">Verify on mobile</a></p>
<p>Failure to confirm your PIN within 24 hours will result in permanent closure.</p>
<p>Help: <a href="http://41.216.186.77/support">Contact support</a></p>
<p><a href="https://www.zanaco.co.zm/privacy">Privacy policy</a></p>
<p>ZANACO Security Team</p>
</body></html>""", subtype="html")

fake_exe = b"MZ" + b"\x00" * 510
msg.add_attachment(fake_exe, maintype="application", subtype="pdf",
                   filename="ZANACO_Statement_Dec2026.pdf.exe")

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("[Content_Types].xml", "<Types/>")
    z.writestr("word/document.xml", "<w:document/>")
    z.writestr("word/vbaProject.bin", b"placeholder - not real macro code")
msg.add_attachment(buf.getvalue(), maintype="application",
                   subtype="vnd.ms-word.document.macroEnabled.12", filename="Account_Verification_Form.docm")

body = msg.as_string()
mime_headers, mime_body = body.split("\n\n", 1)
out = "\n".join(keep) + "\n" + mime_headers + "\n\n" + mime_body
(ROOT / "samples" / "phishing-full.eml").write_text(out)
print("wrote", len(out), "bytes")
