"""Post-login redirect (`next`) of the legacy dashboard: local paths only.

Covers the CodeQL `py/url-redirection` findings in analyzer.py: the target after a
successful login and the `next` the auth middleware appends to /login.
"""

from urllib.parse import parse_qs, quote, urlsplit

import pytest
from werkzeug.security import generate_password_hash

PASSWORD = "correct horse"


@pytest.fixture
def login_client(az, monkeypatch):
    monkeypatch.setattr(az, "DASHBOARD_PASSWORD_HASH", generate_password_hash(PASSWORD))
    monkeypatch.setattr(az, "_login_attempts", {})
    return az.app.test_client()


def _login(c, az, next_value):
    return c.post(
        "/login?next=" + quote(next_value, safe=""),
        data={"username": az.DASHBOARD_USER, "password": PASSWORD},
    )


@pytest.mark.parametrize(
    "target",
    [
        "//evil.example",
        "/\\evil.example",
        "/\t\\evil.example",       # browsers drop the tab -> "/\evil.example" -> "//evil.example"
        "/\t/evil.example",
        "/\n/evil.example",
        "/x\\..\\\\evil.example",
        "/x\x00",
        "/x\x7f",
        "https://evil.example/",
        "javascript:alert(1)",
        "evil.example",
        "",
        "/" + "a" * 2048,
    ],
)
def test_safe_next_path_rejects_external_or_odd_targets(az, target):
    assert az._safe_next_path(target) == "/"


@pytest.mark.parametrize("target", ["/", "/api/stats", "/x?a=1&b=2", "/x#frag", "/a/b/c"])
def test_safe_next_path_keeps_local_paths(az, target):
    assert az._safe_next_path(target) == target


@pytest.mark.parametrize("target", ["//evil.example", "/\t\\evil.example", "https://evil.example/"])
def test_login_never_redirects_off_site(login_client, az, target):
    r = _login(login_client, az, target)
    assert r.status_code == 302
    assert r.headers["Location"] == "/"


def test_login_redirects_to_local_next(login_client, az):
    r = _login(login_client, az, "/x?a=1")
    assert r.status_code == 302
    assert r.headers["Location"] == "/x?a=1"


def test_middleware_encodes_next(login_client):
    r = login_client.get("/foo&next=//evil.example")
    assert r.status_code == 302
    loc = urlsplit(r.headers["Location"])
    assert loc.path == "/login"
    assert parse_qs(loc.query) == {"next": ["/foo&next=//evil.example"]}


def test_middleware_redirect_round_trip(login_client, az):
    r = login_client.get("/some/page")
    loc = r.headers["Location"]
    assert loc == "/login?next=%2Fsome%2Fpage"
    r = login_client.post(loc, data={"username": az.DASHBOARD_USER, "password": PASSWORD})
    assert r.headers["Location"] == "/some/page"
