import json
import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import app as appmod
import redirects

RAW_FEATURE_NAMES = {
    "qty_dot_url", "qty_hyphen_url", "qty_underline_url", "qty_slash_url",
    "qty_questionmark_url", "qty_equal_url", "qty_at_url", "qty_and_url",
    "qty_exclamation_url", "length_url", "qty_tld_url", "domain_length",
    "domain_in_ip", "qty_params", "email_in_url", "url_shortened",
}


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    appmod.limiter.reset()
    yield
    appmod.limiter.reset()


@pytest.fixture()
def client():
    return appmod.app.test_client()


def post_url(client, url):
    return client.post("/api/check", json={"url": url})


def assert_error_shape(response, status, code):
    assert response.status_code == status
    body = response.get_json()
    assert body["ok"] is False
    assert body["error"]["code"] == code
    assert body["error"]["message"]
    assert body["meta"]["request_id"]
    assert "data" not in body
    return body


def safe_expansion(final_url="https://example.com/landing"):
    return {
        "attempted": True,
        "status": "expanded",
        "final_url": final_url,
        "final_defanged_url": final_url.replace("https://", "hxxps://").replace(".", "[.]"),
        "hops": [{"from_host": "bit.ly", "to_host": "example.com", "method": "redirect"}],
        "message": "We followed the redirect without opening the final page.",
    }


def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ok"
    assert body["model_loaded"] is True
    assert body["model"] == "rf_v3.joblib"
    assert body["version"] == appmod.APP_VERSION


def test_api_check_safe_result_is_presented_in_plain_english(client):
    response = post_url(client, "example.com")
    assert response.status_code == 200
    body = response.get_json()
    assert body["ok"] is True
    assert body["meta"]["request_id"]
    assert body["meta"]["model"] == "rf_v3.joblib"

    data = body["data"]
    assert data["input_url"] == "https://example.com/"
    assert data["verdict"]["key"] == "safe"
    assert data["verdict"]["label"] == "Safe"
    assert data["confidence"]["score"] >= 50
    assert data["risk"]["level"]["key"] == "low"
    assert data["risk"]["score"] < 25
    assert data["defanged_url"] == "hxxps://example[.]com/"
    assert data["was_expanded"] is False
    assert data["why"]["rule"]["fired"] is False
    assert data["why"]["rule"]["name"] == "No special rule matched"
    assert data["why"]["signals"]
    assert data["advice"]

    why_json = json.dumps(data["why"])
    for raw_name in RAW_FEATURE_NAMES:
        assert raw_name not in why_json


def test_api_check_dangerous_brand_result(client):
    response = post_url(client, "paypa1.com/signin")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["input_url"] == "https://paypa1.com/signin"
    assert data["verdict"]["key"] == "dangerous"
    assert data["verdict"]["label"] == "Dangerous"
    assert data["confidence"]["score"] == 99.5
    assert data["risk"]["level"]["label"] == "Critical"
    assert data["why"]["rule"]["fired"] is True
    assert data["why"]["rule"]["name"] == "Brand impersonation"
    assert "PayPal" in data["why"]["rule"]["explanation"]
    assert data["defanged_url"] == "hxxps://paypa1[.]com/signin"
    why_json = json.dumps(data["why"])
    for raw_name in RAW_FEATURE_NAMES:
        assert raw_name not in why_json


def test_api_check_private_address_is_not_dressed_up_as_safe_or_dangerous(client):
    response = post_url(client, "http://192.168.1.1/admin/config.php")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["verdict"]["key"] == "unknown"
    assert data["verdict"]["label"] == "Not assessed"
    assert data["confidence"] is None
    assert data["risk"]["score"] is None
    assert data["risk"]["level"]["label"] == "Not rated"


def test_api_check_handles_trusted_redirect_wrapper_without_network(client, monkeypatch):
    def fail_network(*args, **kwargs):
        pytest.fail("network request made for a trusted redirect wrapper")

    monkeypatch.setattr(redirects.requests, "head", fail_network)
    monkeypatch.setattr(redirects.requests, "get", fail_network)
    response = post_url(client, "https://www.google.com/url?q=http://evil.com/login")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["was_expanded"] is True
    assert data["destination"]["status"] == "expanded"
    assert data["destination"]["final_url"] == "http://evil.com/login"
    assert data["destination"]["hops"][0]["from_host"] == "www.google.com"
    assert data["destination"]["hops"][0]["to_host"] == "evil.com"
    # The original redirect-wrapper rule stays in force; it is not downgraded.
    assert data["verdict"]["key"] == "suspicious"
    assert data["why"]["rule"]["name"] == "User-hosted page"
    assert data["destination"]["assessment"] is not None


def test_short_link_to_safe_destination_keeps_caution_and_shows_destination(client, monkeypatch):
    monkeypatch.setattr(appmod, "expand_link", lambda *a, **k: safe_expansion())
    response = post_url(client, "https://bit.ly/abc123")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["was_expanded"] is True
    assert data["verdict"]["key"] == "suspicious"
    assert data["why"]["rule"]["name"] == "Shortened link"
    assert data["checked_url"] == "https://bit.ly/abc123"
    assert data["defanged_url"] == "hxxps://bit[.]ly/abc123"
    assert data["destination"]["final_url"] == "https://example.com/landing"
    assert data["destination"]["final_defanged_url"] == "hxxps://example[.]com/landing"
    assert data["destination"]["assessment"]["verdict"]["key"] == "safe"
    assert data["destination"]["is_primary"] is False


def test_short_link_to_dangerous_destination_escalates_result(client, monkeypatch):
    monkeypatch.setattr(
        appmod, "expand_link",
        lambda *a, **k: safe_expansion("https://paypa1.com/signin"),
    )
    response = post_url(client, "https://bit.ly/abc123")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["was_expanded"] is True
    assert data["verdict"]["key"] == "dangerous"
    assert data["checked_url"] == "https://paypa1.com/signin"
    assert data["defanged_url"] == "hxxps://paypa1[.]com/signin"
    assert data["original_defanged_url"] == "hxxps://bit[.]ly/abc123"
    assert data["why"]["rule"]["name"] == "Brand impersonation"
    assert data["destination"]["is_primary"] is True
    assert data["analysis"]["ioc"]["root_domain"] == "paypa1.com"
    assert data["original_analysis"]["ioc"]["root_domain"] == "bit.ly"


def test_short_link_expansion_failure_keeps_original_caution(client, monkeypatch):
    monkeypatch.setattr(appmod, "expand_link", lambda *a, **k: {
        "attempted": True,
        "status": "failed",
        "final_url": None,
        "final_defanged_url": None,
        "hops": [],
        "message": "We couldn't reach the link to reveal its destination.",
    })
    response = post_url(client, "https://bit.ly/abc123")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["was_expanded"] is False
    assert data["verdict"]["key"] == "suspicious"
    assert data["destination"]["status"] == "failed"
    assert data["destination"]["assessment"] is None
    assert "couldn't reach" in data["destination"]["message"]


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        ({"url": ""}, "EMPTY_URL"),
        ({"url": "   "}, "EMPTY_URL"),
        ({"url": 123}, "INVALID_URL"),
        ({"url": None}, "INVALID_URL"),
        ({}, "INVALID_URL"),
        ({"url": "hello"}, "INVALID_URL"),
        ({"url": "https://example.com/a b"}, "INVALID_URL"),
        ({"url": "javascript:alert(1)"}, "UNSUPPORTED_SCHEME"),
        ({"url": "ftp://example.com/file"}, "UNSUPPORTED_SCHEME"),
        ({"url": "https://example.com/" + "a" * 3000}, "URL_TOO_LONG"),
    ],
)
def test_api_validation_errors_are_consistent(client, payload, code):
    response = client.post("/api/check", json=payload)
    assert_error_shape(response, 400, code)


def test_api_invalid_json_is_consistent(client):
    response = client.post("/api/check", data="{not json", content_type="application/json")
    assert_error_shape(response, 400, "INVALID_REQUEST")

    response = client.post("/api/check", data="url=example.com", content_type="application/x-www-form-urlencoded")
    assert_error_shape(response, 400, "INVALID_REQUEST")


def test_api_unknown_route_and_wrong_method_are_consistent(client):
    assert_error_shape(client.get("/api/check"), 405, "METHOD_NOT_ALLOWED")
    assert_error_shape(client.get("/api/does-not-exist"), 404, "NOT_FOUND")


def test_api_oversized_body_returns_json_413(client):
    response = client.post(
        "/api/check",
        data=b"{" + b"x" * (9 * 1024) + b"}",
        content_type="application/json",
    )
    assert_error_shape(response, 413, "PAYLOAD_TOO_LARGE")
    # Legacy endpoint keeps its original error shape.
    legacy = client.post("/check", data=b"{" + b"x" * (9 * 1024) + b"}", content_type="application/json")
    assert legacy.status_code == 413
    assert legacy.get_json() == {"error": "Request body too large"}


def test_api_rate_limit_returns_consistent_429(client):
    for _ in range(20):
        response = post_url(client, "")
        assert response.status_code == 400

    limited = post_url(client, "")
    assert_error_shape(limited, 429, "RATE_LIMITED")
    assert limited.headers.get("Retry-After")


def test_api_unexpected_error_returns_consistent_500_without_leaking_details(client, monkeypatch, caplog):
    secret = "SUPERSECRET-QUERY-VALUE"

    def boom(url):
        raise RuntimeError("internal failure for " + url)

    monkeypatch.setattr(appmod, "get_prediction_result", boom)
    caplog.set_level(logging.INFO, logger="linkdefuser")
    response = post_url(client, f"https://example.com/private-path?token={secret}")
    assert_error_shape(response, 500, "ANALYSIS_FAILED")
    logged = caplog.text
    assert secret not in logged
    assert "private-path" not in logged
    assert "internal failure" not in logged
    assert "error_type=RuntimeError" in logged


def test_logs_never_contain_full_url_path_or_query(client, caplog):
    secret = "SUPERSECRET-TOKEN-123"
    caplog.set_level(logging.INFO, logger="linkdefuser")
    response = post_url(client, f"https://example.com/private/account?token={secret}#frag")
    assert response.status_code == 200
    logged = caplog.text
    assert secret not in logged
    assert "private/account" not in logged
    assert "token=" not in logged
    assert "host=example.com" in logged
    assert "url_id=" in logged
    assert "request_id=" in logged
    assert "verdict=" in logged


def test_legacy_check_endpoint_still_returns_raw_analysis(client):
    response = client.post("/check", json={"url": "example.com"})
    assert response.status_code == 200
    body = response.get_json()
    assert body["url"] == "https://example.com/"
    assert body["model_used"] == "rf_v3.joblib"
    assert body["level"] == "safe"
    assert "top_features" in body
    assert "verdict" in body
    assert "ok" not in body


def test_legacy_check_rejects_bad_input_with_original_error_shape(client):
    for payload in ({"url": 123}, {"url": ""}, {"url": "hello"}, {"url": "http://[::1"}):
        response = client.post("/check", json=payload)
        assert response.status_code == 400
        assert response.get_json() == {"error": "Invalid request"}
