"""Inspect email attachments without opening or running them.

For each attachment: hashes (for VirusTotal / evidence), the real file type from its
first bytes ("magic bytes"), and warning signs such as double extensions or macros.
"""

import hashlib
import io
import zipfile

DANGEROUS_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1",
    "jar", "msi", "lnk", "dll", "cpl", "reg", "iso", "img", "vhd", "apk", "sh",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppsm"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "rtf"}

# Declared MIME type keyword -> the start of the real_type name we'd expect
DECLARED_EXPECTS = {"pdf": "PDF", "image/png": "PNG", "image/jpeg": "JPEG", "image/gif": "GIF",
                    "msword": "Legacy Office", "openxmlformats": "ZIP", "macroenabled": "ZIP",
                    "application/zip": "ZIP"}

# (prefix bytes, type name, extensions that normally use it)
MAGIC = [
    (b"MZ", "Windows executable (EXE/DLL)", {"exe", "dll", "scr", "com", "cpl", "sys"}),
    (b"%PDF", "PDF document", {"pdf"}),
    (b"PK\x03\x04", "ZIP archive / Office document", {"zip", "docx", "xlsx", "pptx", "docm", "xlsm",
                                                       "pptm", "jar", "apk", "odt"}),
    (b"\xd0\xcf\x11\xe0", "Legacy Office document (OLE)", {"doc", "xls", "ppt", "msi", "msg"}),
    (b"Rar!", "RAR archive", {"rar"}),
    (b"7z\xbc\xaf", "7-Zip archive", {"7z"}),
    (b"\x1f\x8b", "GZIP archive", {"gz", "tgz"}),
    (b"\x89PNG", "PNG image", {"png"}),
    (b"\xff\xd8\xff", "JPEG image", {"jpg", "jpeg"}),
    (b"GIF8", "GIF image", {"gif"}),
    (b"{\\rtf", "RTF document", {"rtf"}),
    (b"\x7fELF", "Linux executable", {"elf", "so", "bin"}),
]


def detect_type(data):
    for prefix, name, exts in MAGIC:
        if data.startswith(prefix):
            return name, exts
    if data[:512].lstrip().lower().startswith((b"<html", b"<!doctype html", b"<script")):
        return "HTML/script", {"html", "htm"}
    if b"CD001" in data[32768:32775]:
        return "ISO disk image", {"iso", "img"}
    return "Unknown/text", set()


def _ext(name):
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def inspect_attachment(filename, declared_type, data):
    filename = filename or "(no name)"
    ext = _ext(filename)
    real_type, real_exts = detect_type(data)
    flags, contents = [], []

    def flag(severity, msg):
        flags.append({"severity": severity, "message": msg})

    parts = filename.lower().split(".")
    if len(parts) >= 3 and parts[-2] in DOC_EXT and parts[-1] in DANGEROUS_EXT:
        flag("high", f"Double extension: looks like a .{parts[-2]} but is really a .{parts[-1]}.")
    if ext in DANGEROUS_EXT:
        flag("high", f".{ext} files can run code on the computer when opened.")
    if ext in MACRO_EXT:
        flag("high", f".{ext} is a macro-enabled Office file. Macros are a common way to deliver malware.")
    if real_exts and ext and ext not in real_exts:
        flag("high", f"Name says .{ext} but the content is a {real_type}.")
    if real_type.startswith("Windows executable") and ext not in DANGEROUS_EXT:
        flag("high", "Contains a Windows program disguised under another file type.")
    declared = (declared_type or "").lower()
    for keyword, expected in DECLARED_EXPECTS.items():
        if keyword in declared and real_type != "Unknown/text" and not real_type.startswith(expected):
            flag("high", f"The email labels it as {declared_type} but the content is a {real_type}.")
            break
    if "  " in filename or "‮" in filename:
        flag("high", "Filename uses hidden spacing or reversed-text characters to disguise its extension.")

    # Look inside ZIP-based files (archives and Office documents) without extracting
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
                if any(info.flag_bits & 0x1 for info in zf.infolist()):
                    flag("high", "Password-protected archive. Often used to slip malware past scanners.")
                if any(n.lower().endswith("vbaproject.bin") for n in names):
                    flag("high", "Contains VBA macro code (vbaProject.bin).")
                if ext in ARCHIVE_EXT:
                    contents = names[:50]
                    risky = [n for n in names if _ext(n) in DANGEROUS_EXT | MACRO_EXT]
                    if risky:
                        flag("high", f"Archive contains risky files: {', '.join(risky[:5])}.")
        except zipfile.BadZipFile:
            flag("medium", "Damaged or disguised ZIP structure.")

    return {
        "filename": filename,
        "declared_type": declared_type,
        "real_type": real_type,
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "contents": contents,
        "flags": flags,
    }
