"""Regression tests for trust and brand-rule behaviour.

Each case here was a real misclassification found in review:
- first-party Google services were rated Suspicious as "User-hosted page";
- a cloud-hosted bucket with login wording was rated Safe via the allowlist;
- an ordinary site with a brand word in its name was rated Dangerous.
"""
import pytest

import app as appmod


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    appmod.limiter.reset()
    yield
    appmod.limiter.reset()


def check(url: str) -> dict:
    client = appmod.app.test_client()
    response = client.post("/api/check", json={"url": url})
    assert response.status_code == 200, response.get_json()
    return response.get_json()["data"]


@pytest.mark.parametrize("url", [
    "https://mail.google.com/",
    "https://accounts.google.com/ServiceLogin",
    "https://calendar.google.com/",
])
def test_first_party_google_services_are_not_user_hosted(url):
    data = check(url)
    assert data["verdict"]["key"] == "safe"
    assert data["why"]["rule"]["name"] == "Trusted domain"


@pytest.mark.parametrize("url", [
    "https://docs.google.com/document/d/abc/edit",
    "https://drive.google.com/file/d/abc/view",
])
def test_user_published_google_services_stay_user_hosted(url):
    data = check(url)
    assert data["why"]["rule"]["name"] == "User-hosted page"
    assert data["verdict"]["key"] != "safe"


def test_cloud_bucket_with_login_wording_is_not_safe():
    data = check("http://login-secure-verify.s3.amazonaws.com/signin")
    assert data["verdict"]["key"] != "safe"
    assert data["why"]["rule"]["name"] == "User-hosted page"


def test_brand_word_without_lure_wording_is_suspicious_not_dangerous():
    data = check("https://apple-pie-recipes.org/")
    assert data["verdict"]["key"] == "suspicious"
    assert data["why"]["rule"]["name"] == "Brand name in domain"
    assert data["risk"]["score"] < 75


def test_brand_with_lure_wording_stays_dangerous():
    data = check("https://secure-paypal-account.com/login")
    assert data["verdict"]["key"] == "dangerous"
    assert data["why"]["rule"]["name"] == "Brand impersonation"


@pytest.mark.parametrize("url, expected", [
    ("https://apple-pie-recipes.org/", False),
    ("https://www.amazon.in/", False),
    ("https://example.in/sign-in", True),
    ("https://secure-paypal-account.com/", True),
    ("https://bank.example/verify", True),
])
def test_has_lure_keyword(url, expected):
    assert appmod.has_lure_keyword(url) is expected


@pytest.mark.parametrize("url", [
    "https://translate.google.com/translate?sl=auto&tl=en&u=https://example.net/signin",
    "https://photos.google.com/share/abc123",
])
def test_google_proxy_and_user_content_hosts_are_user_hosted(url):
    data = check(url)
    assert data["why"]["rule"]["name"] == "User-hosted page"
    assert data["verdict"]["key"] != "safe"


def test_brand_with_support_or_restore_wording_is_dangerous():
    data = check("https://paypal-support-center.top/restore-access")
    assert data["verdict"]["key"] == "dangerous"


def test_cloud_bucket_login_with_very_high_score_is_dangerous():
    data = check("http://login-secure-verify.s3.amazonaws.com/signin")
    assert data["verdict"]["key"] == "dangerous"


@pytest.mark.parametrize("url", [
    "https://accounts.google.com/ServiceLogin",
    "https://calendar.google.com/calendar/u/0/r",
])
def test_ordinary_google_sign_in_pages_stay_safe(url):
    data = check(url)
    assert data["verdict"]["key"] == "safe"
