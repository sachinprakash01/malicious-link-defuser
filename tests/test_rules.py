import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest
from app import (
    app,
    parse_host,
    get_root_domain,
    check_brand_impersonation,
    is_trusted,
    is_private_ip,
    get_prediction_result,
)


def test_youtube_benign_trusted():
    parsed, host = parse_host("https://www.youtube.com/watch?v=dQw4w9WgXcQ")
    root = get_root_domain(host)
    is_imp, brand = check_brand_impersonation(host, root)
    assert not is_imp
    assert is_trusted(host, root)


def test_youtube_impersonation_flagged():
    parsed, host = parse_host("http://youtube.com-verify-account.xyz/login.php")
    root = get_root_domain(host)
    is_imp, brand = check_brand_impersonation(host, root)
    assert is_imp
    assert brand == "youtube"


def test_github_io_untrusted_host():
    parsed, host = parse_host("https://evil.github.io/login")
    root = get_root_domain(host)
    assert not is_trusted(host, root)


def test_google_user_content_subdomain_untrusted():
    parsed, host = parse_host("https://docs.google.com/forms/d/abc")
    root = get_root_domain(host)
    assert not is_trusted(host, root)


def test_amazonaws_not_impersonation():
    parsed, host = parse_host("https://aws.amazonaws.com")
    root = get_root_domain(host)
    is_imp, brand = check_brand_impersonation(host, root)
    assert not is_imp


def test_pineapple_not_impersonation():
    parsed, host = parse_host("http://pineapple.com")
    root = get_root_domain(host)
    is_imp, brand = check_brand_impersonation(host, root)
    assert not is_imp


def test_userinfo_hostname_parsing():
    parsed, host = parse_host("http://user:pass@evil.com")
    assert host == "evil.com"


def test_private_ip_branch_not_phishing():
    r = get_prediction_result("http://192.168.1.1/admin")
    assert r["verdict"] != "Malicious / Phishing"
    assert r["verdict"] == "Private / Local Address"


def test_url_length_limit_returns_400():
    client = app.test_client()
    long_url = "http://example.com/" + "a" * 3000
    response = client.post("/check", json={"url": long_url})
    assert response.status_code == 400


@pytest.mark.xfail(
    strict=True,
    reason="rf_v3 currently scores ~39%, model must be fixed, not the test",
)
def test_youtube_raw_ml_score_below_30():
    r = get_prediction_result("https://www.youtube.com/watch?v=dQw4w9WgXcQ")
    actual_score = r["raw_ml_score"]
    print(f"\n[INFO] YouTube raw ML score (rf_v3): {actual_score}%")
    assert actual_score < 30


@pytest.mark.parametrize("url", [
    "https://www.google.de/",
    "https://accounts.google.co.uk/ServiceLogin",
    "https://www.paypal.co.uk/verify",
    "https://aws.amazon.com",
    "http://pineapple.com",
])
def test_brand_regression_not_impersonation(url):
    _, host = parse_host(url)
    root = get_root_domain(host)
    is_imp, brand = check_brand_impersonation(host, root)
    assert not is_imp, f"{url} was falsely flagged as {brand}"


@pytest.mark.parametrize("url", [
    "http://paypa1.com/signin",
    "http://xn--pypal-4ve.com/login",
    "https://login.microsoftonline.com.evil.com/",
    "http://youtube.com-verify-account.xyz/login.php",
])
def test_brand_regression_impersonation(url):
    _, host = parse_host(url)
    root = get_root_domain(host)
    is_imp, _ = check_brand_impersonation(host, root)
    assert is_imp, f"{url} was not flagged as brand impersonation"


def test_open_redirect_not_trusted_branch():
    r = get_prediction_result("https://www.google.com/url?q=http://evil.com/login")
    assert not r["is_authority"]
    assert not r["is_defused"]
    assert r["rule_override"] != "AUTHORITY ALLOWLIST RULE"
    assert r["verdict"] != "Likely Safe"


@pytest.mark.parametrize("url", [
    "http://2130706433/login",
    "http://0x7f000001/login",
    "http://0177.0.0.1/login",
    "http://127.1/login",
])
def test_private_obfuscated_ips_are_neutral(url):
    r = get_prediction_result(url)
    assert r["verdict"] == "Private / Local Address"
    assert r["defuser_status"] == "neutral"
    assert r["risk_score"] is None
    assert r["level"] == "not_assessed"


def test_public_obfuscated_ip_is_flagged():
    r = get_prediction_result("http://134744072/login")
    assert r["verdict"] == "Obfuscated IP host"
    assert r["level"] in ("suspicious", "malicious")
