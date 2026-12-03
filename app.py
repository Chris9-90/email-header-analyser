"""Email Header Analyser - Flask web app.

Local:       python app.py                then open http://127.0.0.1:5000
Production:  gunicorn app:app             (see DEPLOY.md)

Settings come from environment variables:
  SECRET_KEY       random string used to sign login sessions (required in production)
  DATABASE_PATH    where the SQLite database lives (default: cases.db next to app.py)
  ADMIN_USERNAME / ADMIN_PASSWORD / ADMIN_FULL_NAME
                   if set, this admin account is created/updated at startup
  PRODUCTION=1     turns on secure cookies (HTTPS only)
"""

import hmac
import os
import secrets
from functools import wraps
from pathlib import Path

import click
from werkzeug.middleware.proxy_fix import ProxyFix
from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, request,
                   session, url_for)

from accounts import LoginLimiter, UserStore
from analyser import analyse
from cases import CaseStore
from pdf_report import build_pdf

BASE = Path(__file__).parent
SAMPLES_DIR = BASE / "samples"
MAX_UPLOAD = 25 * 1024 * 1024  # 25 MB, enough for .eml files with attachments
PRODUCTION = os.environ.get("PRODUCTION") == "1"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.environ.get("DATABASE_PATH") or str(BASE / "cases.db"),
    MAX_CONTENT_LENGTH=MAX_UPLOAD,
    CSRF_ENABLED=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=PRODUCTION,
    PERMANENT_SESSION_LIFETIME=8 * 3600,  # log out after 8 hours
)
if PRODUCTION:
    # Behind a hosting proxy (Render etc.): use the visitor's real IP from X-Forwarded-For,
    # otherwise every visitor shares the proxy's IP and the login lockout would hit everyone.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
if PRODUCTION and not os.environ.get("SECRET_KEY"):
    raise RuntimeError("Set the SECRET_KEY environment variable in production.")

limiter = LoginLimiter(max_failures=5, window_seconds=600)
PUBLIC_ENDPOINTS = {"login", "setup", "static"}


# ---------------------------------------------------------------- storage

def _stores():
    """One CaseStore/UserStore per database path (tests switch databases)."""
    key = app.config["DATABASE"]
    stores = app.extensions.setdefault("stores", {})
    if key not in stores:
        users = UserStore(key)
        admin_user, admin_pass = os.environ.get("ADMIN_USERNAME"), os.environ.get("ADMIN_PASSWORD")
        if admin_user and admin_pass:
            users.ensure(admin_user, os.environ.get("ADMIN_FULL_NAME", admin_user), admin_pass, is_admin=True)
        stores[key] = {"cases": CaseStore(key), "users": users}
    return stores[key]


def store():
    return _stores()["cases"]


def users():
    return _stores()["users"]


# ---------------------------------------------------------------- security

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def security_checks():
    g.user = users().get(session["user_id"]) if session.get("user_id") else None

    # First run: no accounts exist yet, so send everyone to the setup page
    if request.endpoint != "static" and request.endpoint != "setup" and not users().list():
        return redirect(url_for("setup"))

    if request.endpoint not in PUBLIC_ENDPOINTS and g.user is None:
        if request.path.startswith("/api/"):
            return jsonify({"error": "login required"}), 401
        return redirect(url_for("login", next=request.path))

    # Cross-site request forgery protection for every form submission
    if request.method == "POST" and app.config["CSRF_ENABLED"] and not request.path.startswith("/api/"):
        sent = request.form.get("csrf_token", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Invalid or missing security token. Reload the page and try again.")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://unpkg.com; "
        "img-src 'self' data: https://*.tile.openstreetmap.org https://unpkg.com; "
        "form-action 'self'; frame-ancestors 'none'")
    if PRODUCTION:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not g.user or not g.user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def current_name():
    return f'{g.user["full_name"]} ({g.user["username"]})' if g.user else None


# ---------------------------------------------------------------- helpers

def decode_bytes(data):
    for enc in ("utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def header_section(text):
    """Everything before the first blank line, i.e. the headers without the body."""
    text = text.replace("\r\n", "\n").lstrip("\n")
    return text.split("\n\n", 1)[0]


def samples():
    files = sorted(SAMPLES_DIR.glob("*.txt")) + sorted(SAMPLES_DIR.glob("*.eml"))
    return {p.stem: p.read_text() for p in files}


def client_ip():
    return request.remote_addr or "unknown"


# ---------------------------------------------------------------- accounts

@app.route("/setup", methods=["GET", "POST"])
def setup():
    """Create the first (admin) account. Only available while no accounts exist."""
    if users().list():
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        try:
            if request.form.get("password") != request.form.get("confirm"):
                raise ValueError("Passwords don't match.")
            uid = users().create(request.form.get("username", ""), request.form.get("full_name", ""),
                                 request.form.get("password", ""), is_admin=True)
            session.clear()
            session["user_id"] = uid
            return redirect(url_for("index"))
        except ValueError as exc:
            error = str(exc)
    return render_template("setup.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        ip = client_ip()
        if limiter.blocked(ip):
            error = "Too many failed attempts. Wait 10 minutes and try again."
        else:
            user = users().authenticate(request.form.get("username"), request.form.get("password"))
            if user:
                limiter.reset(ip)
                session.clear()  # new session on login prevents session fixation
                session.permanent = True
                session["user_id"] = user["id"]
                app.logger.info("Login: %s from %s", user["username"], ip)
                nxt = request.args.get("next", "")
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("index"))
            limiter.record_failure(ip)
            app.logger.warning("Failed login for %r from %s", request.form.get("username"), ip)
            error = "Wrong username or password."
    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/users", methods=["GET", "POST"])
@admin_required
def users_admin():
    error = None
    if request.method == "POST":
        try:
            users().create(request.form.get("username", ""), request.form.get("full_name", ""),
                           request.form.get("password", ""), is_admin=request.form.get("is_admin") == "on")
            flash(f'Account "{request.form.get("username")}" created.')
            return redirect(url_for("users_admin"))
        except ValueError as exc:
            error = str(exc)
    return render_template("users.html", users=users().list(), error=error)


@app.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def user_delete(user_id):
    if user_id == g.user["id"]:
        flash("You can't delete your own account.")
    else:
        users().delete(user_id)
    return redirect(url_for("users_admin"))


# ---------------------------------------------------------------- analysis & cases

@app.route("/")
def index():
    return render_template("index.html", samples=samples())


@app.route("/analyse", methods=["POST"])
def analyse_view():
    upload = request.files.get("eml_file")
    if upload and upload.filename:
        evidence = upload.read()
        source = upload.filename
        text = decode_bytes(evidence)
    else:
        text = request.form.get("headers", "")
        evidence = text.encode("utf-8")
        source = "pasted"

    if not text.strip():
        return render_template("index.html", error="Paste some headers or upload an .eml file first.",
                               samples=samples()), 400

    headers = header_section(text)
    # Analyse the full original (headers + body + attachments) when a body is present
    result = analyse(evidence if source != "pasted" else text,
                     do_ip_lookup=request.form.get("ip_lookup") == "on",
                     do_dns=request.form.get("dns_check") == "on")
    case_id = store().create(result, headers, evidence, investigator=current_name(), source=source)
    return redirect(url_for("case_view", case_id=case_id))


@app.route("/cases")
def cases_list():
    q = request.args.get("q", "").strip()
    return render_template("cases.html", cases=store().list(q or None), q=q,
                           stats=None if q else store().stats())


@app.route("/cases/<int:case_id>")
def case_view(case_id):
    case = store().get(case_id)
    if not case:
        abort(404)
    return render_template("report.html", case=case, r=case["result"])


@app.route("/cases/<int:case_id>/notes", methods=["POST"])
def case_notes(case_id):
    if not store().get(case_id):
        abort(404)
    store().update_notes(case_id, request.form.get("notes", ""), current_name())
    return redirect(url_for("case_view", case_id=case_id) + "#notes")


@app.route("/cases/<int:case_id>/pdf")
def case_pdf(case_id):
    if not store().get(case_id):
        abort(404)
    store().log_action(case_id, "PDF report exported", current_name())
    case = store().get(case_id)  # include the export in the audit log
    return Response(build_pdf(case), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{case["case_ref"]}.pdf"'})


@app.route("/cases/<int:case_id>/evidence")
def case_evidence(case_id):
    ev = store().get_evidence(case_id)
    if not ev:
        abort(404)
    store().log_action(case_id, "Original evidence downloaded", current_name())
    name = ev["source"] if ev["source"] != "pasted" else f'{ev["case_ref"]}-headers.txt'
    name = "".join(ch for ch in name if ch.isalnum() or ch in "._- ") or "evidence.eml"
    return Response(ev["evidence"], mimetype="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.route("/cases/<int:case_id>/delete", methods=["POST"])
@admin_required
def case_delete(case_id):
    store().delete(case_id)
    return redirect(url_for("cases_list"))


@app.route("/api/analyse", methods=["POST"])
def analyse_api():
    """JSON API (login required): POST {"headers": "...", "ip_lookup": true, "dns_check": true}. Not saved."""
    data = request.get_json(silent=True) or {}
    raw = data.get("headers", "")
    if not raw.strip():
        return jsonify({"error": "headers is required"}), 400
    result = analyse(raw, do_ip_lookup=bool(data.get("ip_lookup", True)),
                     do_dns=bool(data.get("dns_check", True)))
    for hop in result["parsed"]["hops"]:
        hop["timestamp"] = hop["timestamp"].isoformat() if hop["timestamp"] else None
    return jsonify(result)


# ---------------------------------------------------------------- errors & CLI

@app.errorhandler(413)
def too_large(_):
    return render_template("index.html", error="File is too large (max 25 MB).", samples=samples()), 413


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def http_error(err):
    return render_template("error.html", code=err.code, message=err.description), err.code


@app.cli.command("create-user")
@click.argument("username")
@click.option("--name", prompt="Full name")
@click.option("--admin", is_flag=True, help="Give the account admin rights")
@click.password_option()
def create_user_cmd(username, name, admin, password):
    """Create an investigator account:  flask --app app create-user rajab --admin"""
    try:
        users().create(username, name, password, is_admin=admin)
        click.echo(f"Created {'admin' if admin else 'investigator'} account '{username}'.")
    except ValueError as exc:
        raise click.ClickException(str(exc))


if __name__ == "__main__":
    app.run(debug=not PRODUCTION)
