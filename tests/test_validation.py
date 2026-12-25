import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from url_validation import URLValidationError, defang_url, normalize_url


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "https://example.com/"),
        ("  Example.COM/Path?x=1#frag  ", "https://example.com/Path?x=1#frag"),
        ("HTTP://EXAMPLE.COM:8080/a", "http://example.com:8080/a"),
        ("HTTP://EXAMPLE.COM:8080", "http://example.com:8080/"),
        ("//example.com/a", "https://example.com/a"),
        ("example.com:8080/x", "https://example.com:8080/x"),
        ("user:pass@example.com/x", "https://user:pass@example.com/x"),
        ("https://example.com./", "https://example.com/"),
        ("https://sub.example.co.uk/", "https://sub.example.co.uk/"),
        ("http://2130706433/", "http://2130706433/"),
        ("http://[::1]/admin", "http://[::1]/admin"),
        ("https://xn--fsqu00a.xn--0zwm56d/", "https://xn--fsqu00a.xn--0zwm56d/"),
        ("\u200bhttps://example.com/a\u200b", "https://example.com/a"),
    ],
)
def test_normalize_url_accepts_and_normalises(raw, expected):
    assert normalize_url(raw) == expected


def test_normalize_url_accepts_unicode_hostname():
    normalised = normalize_url("https://b\u00fccher.example/path")
    assert normalised.startswith("https://")
    assert normalised.endswith(".example/path")


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        ("", "EMPTY_URL"),
        ("   \n\t ", "EMPTY_URL"),
        ("\u200b\ufeff", "EMPTY_URL"),
        (None, "INVALID_URL"),
        (123, "INVALID_URL"),
        (["https://example.com"], "INVALID_URL"),
        ("just some words", "INVALID_URL"),
        ("hello", "INVALID_URL"),
        ("localhost:5000", "INVALID_URL"),
        ("https://-bad.example", "INVALID_URL"),
        ("https://sub_domain.example.com", "INVALID_URL"),
        ("https://example.123", "INVALID_URL"),
        ("https://example.c", "INVALID_URL"),
        ("https://example..com", "INVALID_URL"),
        ("https://example.com:99999", "INVALID_URL"),
        ("https://example.com/a b", "INVALID_URL"),
        ("https://example.com/\nnext", "INVALID_URL"),
        ("http://[::1", "INVALID_URL"),
        ("javascript:alert(1)", "UNSUPPORTED_SCHEME"),
        ("data:text/html,hello", "UNSUPPORTED_SCHEME"),
        ("ftp://example.com/file", "UNSUPPORTED_SCHEME"),
        ("mailto:person@example.com", "UNSUPPORTED_SCHEME"),
        ("file:///etc/passwd", "UNSUPPORTED_SCHEME"),
    ],
)
def test_normalize_url_rejects_with_friendly_codes(raw, code):
    with pytest.raises(URLValidationError) as excinfo:
        normalize_url(raw)
    assert excinfo.value.code == code
    assert excinfo.value.status == 400
    assert excinfo.value.message
    # Messages are shown directly to users, so they should not be tracebacks.
    assert "Traceback" not in excinfo.value.message


def test_overlong_input_rejected():
    with pytest.raises(URLValidationError) as excinfo:
        normalize_url("https://example.com/" + "a" * 2100)
    assert excinfo.value.code == "URL_TOO_LONG"


def test_overlong_after_scheme_is_added_is_rejected():
    raw = "example.com/" + "a" * 2036
    assert len(raw) == 2048
    with pytest.raises(URLValidationError) as excinfo:
        normalize_url(raw)
    assert excinfo.value.code == "URL_TOO_LONG"


def test_defang_url_makes_scheme_and_dots_inert():
    assert defang_url("https://example.com/login") == "hxxps://example[.]com/login"
    assert defang_url("http://example.com") == "hxxp://example[.]com"
    assert defang_url("https://www.google.com/url?q=http://evil.com") == (
        "hxxps://www[.]google[.]com/url?q=hxxp://evil[.]com"
    )
