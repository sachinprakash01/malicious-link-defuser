import os
import sys

import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import redirects

TRUSTED = {"google.com", "youtube.com"}
PARAMS = {"url", "u", "q", "redirect", "next"}


class FakeResponse:
    def __init__(self, status_code=200, location=None):
        self.status_code = status_code
        self.headers = {"Location": location} if location else {}
        self.closed = False

    def close(self):
        self.closed = True


def run(url):
    return redirects.expand_link(url, trusted_hosts=TRUSTED, redirect_params=PARAMS)


def test_unknown_host_is_never_contacted(monkeypatch):
    called = []
    monkeypatch.setattr(redirects.requests, "head", lambda *a, **k: called.append(a) or pytest.fail("network used"))
    monkeypatch.setattr(redirects.requests, "get", lambda *a, **k: called.append(a) or pytest.fail("network used"))
    result = run("https://example.com/landing?url=https://other.example")
    assert result["status"] == "not_needed"
    assert result["attempted"] is False
    assert called == []


def test_shortener_redirect_is_expanded_without_requesting_final_page(monkeypatch):
    requested = []

    def fake_head(url, **kwargs):
        requested.append(url)
        assert kwargs["allow_redirects"] is False
        return FakeResponse(301, "https://example.com/final?x=1")

    monkeypatch.setattr(redirects.requests, "head", fake_head)
    monkeypatch.setattr(redirects.requests, "get", lambda *a, **k: pytest.fail("GET should not be needed"))

    result = run("https://bit.ly/abc")
    assert result["status"] == "expanded"
    assert result["final_url"] == "https://example.com/final?x=1"
    assert result["final_defanged_url"] == "hxxps://example[.]com/final?x=1"
    assert result["hops"] == [{"from_host": "bit.ly", "to_host": "example.com", "method": "redirect"}]
    assert requested == ["https://bit.ly/abc"]


def test_trusted_redirect_wrapper_is_decoded_without_network(monkeypatch):
    monkeypatch.setattr(redirects.requests, "head", lambda *a, **k: pytest.fail("network used"))
    monkeypatch.setattr(redirects.requests, "get", lambda *a, **k: pytest.fail("network used"))

    result = run("https://www.google.com/url?q=http://evil.example/login")
    assert result["status"] == "expanded"
    assert result["final_url"] == "http://evil.example/login"
    assert result["hops"][0]["from_host"] == "www.google.com"
    assert result["hops"][0]["to_host"] == "evil.example"
    assert result["hops"][0]["method"] == "embedded redirect"


def test_shortener_to_trusted_wrapper_to_final(monkeypatch):
    requested = []

    def fake_head(url, **kwargs):
        requested.append(url)
        return FakeResponse(302, "https://www.google.com/url?q=https://paypa1.example/signin")

    monkeypatch.setattr(redirects.requests, "head", fake_head)
    result = run("https://bit.ly/abc")
    assert result["status"] == "expanded"
    assert result["final_url"] == "https://paypa1.example/signin"
    assert [h["from_host"] for h in result["hops"]] == ["bit.ly", "www.google.com"]
    assert [h["method"] for h in result["hops"]] == ["redirect", "embedded redirect"]
    # Only the shortener was contacted. The wrapper was decoded from its query.
    assert requested == ["https://bit.ly/abc"]


def test_shortener_redirect_to_private_ip_is_expanded_but_never_contacted(monkeypatch):
    requested = []

    def fake_head(url, **kwargs):
        requested.append(url)
        return FakeResponse(302, "http://127.0.0.1/internal")

    monkeypatch.setattr(redirects.requests, "head", fake_head)
    result = run("https://bit.ly/abc")
    assert result["status"] == "expanded"
    assert result["final_url"] == "http://127.0.0.1/internal"
    assert requested == ["https://bit.ly/abc"]


def test_head_rejected_falls_back_to_bodyless_get(monkeypatch):
    calls = []

    def fake_head(url, **kwargs):
        calls.append(("head", url))
        return FakeResponse(405)

    def fake_get(url, **kwargs):
        calls.append(("get", url))
        assert kwargs["stream"] is True
        assert kwargs["allow_redirects"] is False
        return FakeResponse(302, "https://example.com/")

    monkeypatch.setattr(redirects.requests, "head", fake_head)
    monkeypatch.setattr(redirects.requests, "get", fake_get)
    result = run("https://bit.ly/abc")
    assert result["status"] == "expanded"
    assert calls == [("head", "https://bit.ly/abc"), ("get", "https://bit.ly/abc")]


def test_head_without_location_falls_back_to_get(monkeypatch):
    def fake_head(url, **kwargs):
        return FakeResponse(200)

    def fake_get(url, **kwargs):
        return FakeResponse(301, "https://example.com/final")

    monkeypatch.setattr(redirects.requests, "head", fake_head)
    monkeypatch.setattr(redirects.requests, "get", fake_get)
    result = run("https://bit.ly/abc")
    assert result["status"] == "expanded"
    assert result["final_url"] == "https://example.com/final"


def test_shortener_without_redirect_is_not_expanded(monkeypatch):
    monkeypatch.setattr(redirects.requests, "head", lambda *a, **k: FakeResponse(200))
    monkeypatch.setattr(redirects.requests, "get", lambda *a, **k: FakeResponse(200))
    result = run("https://bit.ly/abc")
    assert result["status"] == "not_expanded"
    assert result["final_url"] is None
    assert "did not reveal" in result["message"]


def test_network_error_is_reported_without_leaking_exception_text(monkeypatch):
    def fake_head(url, **kwargs):
        raise requests.ConnectionError("failed for https://bit.ly/secret-token")

    monkeypatch.setattr(redirects.requests, "head", fake_head)
    result = run("https://bit.ly/abc-secret")
    assert result["status"] == "failed"
    assert "secret-token" not in str(result)
    assert result["final_url"] is None


def test_redirect_loop_is_stopped(monkeypatch):
    monkeypatch.setattr(
        redirects.requests, "head",
        lambda url, **kwargs: FakeResponse(302, "https://bit.ly/abc"),
    )
    result = run("https://bit.ly/abc")
    assert result["status"] == "failed"
    assert "back to itself" in result["message"]


def test_too_many_redirect_hops_stops(monkeypatch):
    locations = {
        "https://bit.ly/a": "https://tinyurl.com/b",
        "https://tinyurl.com/b": "https://goo.gl/c",
        "https://goo.gl/c": "https://t.co/d",
        "https://t.co/d": "https://example.com/never",
    }
    requested = []

    def fake_head(url, **kwargs):
        requested.append(url)
        return FakeResponse(302, locations[url])

    monkeypatch.setattr(redirects.requests, "head", fake_head)
    result = run("https://bit.ly/a")
    assert result["status"] == "not_expanded"
    assert "too many times" in result["message"]
    assert len(requested) == redirects.MAX_REDIRECT_HOPS
    assert "t.co" not in requested


def test_redirect_to_unsupported_scheme_is_rejected(monkeypatch):
    monkeypatch.setattr(
        redirects.requests, "head",
        lambda url, **kwargs: FakeResponse(302, "javascript:alert(1)"),
    )
    result = run("https://bit.ly/abc")
    assert result["status"] == "failed"
    assert "can't check" in result["message"]


def test_shortener_subdomain_is_recognised(monkeypatch):
    monkeypatch.setattr(
        redirects.requests, "head",
        lambda url, **kwargs: FakeResponse(302, "https://example.com/"),
    )
    result = run("https://www.bit.ly/abc")
    assert result["status"] == "expanded"
    assert result["final_url"] == "https://example.com/"
