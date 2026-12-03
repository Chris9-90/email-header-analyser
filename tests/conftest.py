import pytest

import app as webapp


def _fresh_app(tmp_path, csrf):
    webapp.app.config.update(TESTING=True, DATABASE=str(tmp_path / "test.db"), CSRF_ENABLED=csrf)
    webapp.limiter.failures.clear()
    return webapp.app.test_client()


@pytest.fixture
def client(tmp_path):
    """Logged-in admin client with CSRF checks off (feature tests)."""
    c = _fresh_app(tmp_path, csrf=False)
    webapp.users().create("rajab", "Rajab Test", "password123", is_admin=True)
    c.post("/login", data={"username": "rajab", "password": "password123"})
    yield c
    webapp.app.config["CSRF_ENABLED"] = True


@pytest.fixture
def anon(tmp_path):
    """Logged-out client with full security checks on (security tests)."""
    c = _fresh_app(tmp_path, csrf=True)
    yield c
