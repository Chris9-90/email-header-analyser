import re

import app as webapp
from accounts import LoginLimiter, UserStore


def token(page_html):
    return re.search(r'name="csrf_token" value="([^"]+)"', page_html).group(1)


def login(c, username, password):
    t = token(c.get("/login").get_data(as_text=True))
    return c.post("/login", data={"username": username, "password": password, "csrf_token": t})


def test_first_run_redirects_to_setup_and_creates_admin(anon):
    r = anon.get("/")
    assert r.status_code == 302 and "/setup" in r.headers["Location"]
    t = token(anon.get("/setup").get_data(as_text=True))
    r = anon.post("/setup", data={"full_name": "Rajab", "username": "rajab", "password": "s3cretpass",
                                  "confirm": "s3cretpass", "csrf_token": t})
    assert r.status_code == 302
    assert anon.get("/").status_code == 200  # logged in straight away
    assert webapp.users().get_by_username("rajab")["is_admin"] == 1
    assert anon.get("/setup").status_code == 302  # setup can't be reused


def test_pages_require_login(anon):
    webapp.users().create("rajab", "Rajab", "password123", is_admin=True)
    for path in ["/", "/cases", "/cases/1", "/cases/1/pdf", "/users"]:
        r = anon.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path
    assert anon.post("/api/analyse", json={"headers": "x"}).status_code == 401


def test_login_logout_and_wrong_password(anon):
    webapp.users().create("rajab", "Rajab", "password123", is_admin=True)
    assert "Wrong username or password" in login(anon, "rajab", "nope").get_data(as_text=True)
    assert login(anon, "rajab", "password123").status_code == 302
    assert anon.get("/cases").status_code == 200
    t = token(anon.get("/").get_data(as_text=True))
    anon.post("/logout", data={"csrf_token": t})
    assert anon.get("/cases").status_code == 302


def test_brute_force_lockout(anon):
    webapp.users().create("rajab", "Rajab", "password123", is_admin=True)
    for _ in range(5):
        login(anon, "rajab", "wrong-password")
    page = login(anon, "rajab", "password123").get_data(as_text=True)  # even the right password is blocked
    assert "Too many failed attempts" in page


def test_csrf_blocks_forged_form(anon):
    webapp.users().create("rajab", "Rajab", "password123", is_admin=True)
    login(anon, "rajab", "password123")
    r = anon.post("/analyse", data={"headers": "Subject: test\n"})  # no token
    assert r.status_code == 400
    t = token(anon.get("/").get_data(as_text=True))
    assert anon.post("/analyse", data={"headers": "Subject: test\n", "csrf_token": t}).status_code == 302


def test_investigator_cannot_manage_users_or_delete(anon):
    store = webapp.users()
    store.create("admin", "Admin", "password123", is_admin=True)
    store.create("inv", "Investigator", "password123")
    login(anon, "inv", "password123")
    assert anon.get("/users").status_code == 403
    t = token(anon.get("/").get_data(as_text=True))
    anon.post("/analyse", data={"headers": "Subject: test\n", "csrf_token": t})
    assert anon.post("/cases/1/delete", data={"csrf_token": t}).status_code == 403
    page = anon.get("/cases/1").get_data(as_text=True)
    assert "Investigator (inv)" in page  # case is attributed to the logged-in user


def test_admin_adds_user(client):
    client.post("/users", data={"username": "mwila", "full_name": "Mwila B.", "password": "password456"})
    assert "mwila" in client.get("/users").get_data(as_text=True)


def test_security_headers(anon):
    webapp.users().create("rajab", "Rajab", "password123", is_admin=True)
    r = anon.get("/login")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert "HttpOnly" in r.headers.get("Set-Cookie", "")


def test_open_redirect_blocked(anon):
    webapp.users().create("rajab", "Rajab", "password123", is_admin=True)
    t = token(anon.get("/login").get_data(as_text=True))
    r = anon.post("/login?next=//evil.example", data={"username": "rajab", "password": "password123", "csrf_token": t})
    assert r.headers["Location"] == "/"


def test_passwords_are_hashed(tmp_path):
    s = UserStore(str(tmp_path / "u.db"))
    s.create("a", "A", "password123")
    stored = s.get_by_username("a")["password_hash"]
    assert "password123" not in stored and stored.startswith(("scrypt:", "pbkdf2:"))
    assert s.authenticate("a", "password123") and not s.authenticate("a", "bad")


def test_limiter_window():
    lim = LoginLimiter(max_failures=2, window_seconds=600)
    lim.record_failure("ip"); assert not lim.blocked("ip")
    lim.record_failure("ip"); assert lim.blocked("ip")
    lim.reset("ip"); assert not lim.blocked("ip")
