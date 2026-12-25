import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import app as appmod


def run(url):
    return appmod.get_prediction_result(url)


@pytest.mark.parametrize("url", [
    "https://en.wikipedia.org/wiki/Random_forest",
    "https://notebooklm.google.com/notebook/abc123",
    "https://case.edu/",
    "https://finance.yahoo.com/quote/AAPL",
    "https://www.google.de/",
    "https://www.google.com.au/",
    "https://www.google.com./",
    "https://facebook.github.io/react-native/",
    "https://s3.amazonaws.com/bucket/file.pdf",
    "https://purchase.com/",
])
def test_smoke_not_malicious(url):
    r = run(url)
    assert r["verdict"] != "Malicious / Phishing"
    assert r["level"] != "malicious"


def test_smoke_userinfo_does_not_spoof_host():
    r = run("http://google.com:x@evil.com/login")
    assert r["ioc"]["target_host"] == "evil.com"
    assert r["ioc"]["root_domain"] == "evil.com"
    assert r["level"] != "safe"
    assert "safe" not in r["verdict"].lower()


def test_smoke_open_redirect_not_trusted():
    r = run("https://www.google.com/url?q=http://evil.com/login")
    assert not r["is_authority"]
    assert not r["is_defused"]
    assert r["verdict"] != "Likely Safe"
    assert r["rule_override"] != "AUTHORITY ALLOWLIST RULE"


@pytest.mark.parametrize("url", [
    "https://evil.github.io/login",
    "https://docs.google.com/forms/d/e/abc123/viewform",
])
def test_smoke_user_content_never_safe(url):
    r = run(url)
    assert not r["is_defused"]
    assert r["level"] != "safe"
    assert "likely safe" not in r["verdict"].lower()
    assert "user-hosted content" in r["verdict"].lower()


def test_smoke_shortener():
    r = run("https://bit.ly/3xY8zQp")
    assert r["verdict"] == "Suspicious (hidden destination)"
    assert r["level"] == "suspicious"


@pytest.mark.parametrize("url", [
    "http://2130706433/",
    "http://192.168.1.1/admin/config.php",
])
def test_smoke_private_ip_neutral(url):
    r = run(url)
    assert r["verdict"] == "Private / Local Address"
    assert r["defuser_status"] == "neutral"
    assert r["risk_score"] is None
    assert r["level"] == "not_assessed"
    assert "not phishing" not in r["defuser_action"].lower()


def test_smoke_public_ip_suspicious():
    r = run("http://8.8.8.8/login.php")
    assert r["verdict"] == "Suspicious"
    assert r["level"] == "suspicious"


@pytest.mark.parametrize("url", [
    "http://paypa1.com/signin",
    "http://youtube.com-verify-account.xyz/login.php",
    "http://secure-paypal-account.com/login",
])
def test_smoke_brand_impersonation(url):
    r = run(url)
    assert r["is_impersonation"] is True
    assert r["level"] == "malicious"


def test_smoke_host_from_schemeless_query():
    r = run("evil.com/r?u=http://x.com")
    assert r["ioc"]["target_host"] == "evil.com"


def test_smoke_model_and_explanation_metadata():
    r = run("https://en.wikipedia.org/wiki/Random_forest")
    assert r["model_used"] == "rf_v3.joblib"
    assert r["explanation_mode"] == "per-url-shap"


def test_request_body_over_8kb_returns_json_413():
    client = appmod.app.test_client()
    response = client.post(
        "/check",
        data=b"{" + b"x" * (9 * 1024) + b"}",
        content_type="application/json",
    )
    assert response.status_code == 413
    assert response.get_json() == {"error": "Request body too large"}
