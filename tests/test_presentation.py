import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from presentation import build_public_result

RAW_FEATURE_NAMES = {
    "qty_dot_url", "qty_hyphen_url", "qty_underline_url", "qty_slash_url",
    "qty_questionmark_url", "qty_equal_url", "qty_at_url", "qty_and_url",
    "qty_exclamation_url", "length_url", "qty_tld_url", "domain_length",
    "domain_in_ip", "qty_params", "email_in_url", "url_shortened",
}


def feature(name, value, shap_value, direction=None):
    return {
        "name": name,
        "value": value,
        "shap_value": shap_value,
        "direction": direction or ("phishing" if shap_value > 0 else "safe"),
    }


def raw(level, verdict, risk, raw_ml, rule, status, features, host="example.com", action=""):
    return {
        "url": "https://example.com/",
        "level": level,
        "verdict": verdict,
        "risk_score": risk,
        "raw_ml_score": raw_ml,
        "rule_override": rule,
        "threat_class": "test",
        "is_defused": False,
        "defuser_status": status,
        "defuser_action": action,
        "is_authority": rule == "AUTHORITY ALLOWLIST RULE",
        "is_impersonation": rule == "BRAND IMPERSONATION RULE",
        "mitre": {},
        "triage": {},
        "ioc": {
            "defanged_url": "hxxps://example[.]com",
            "sha256": "x",
            "target_host": host,
            "root_domain": host,
            "dns_resolution": "x",
        },
        "top_features": features,
        "all_features": features,
        "anatomy": {"scheme": "HTTPS", "netloc": host, "root_domain": host, "path": "/", "query": "", "is_ip": False, "is_shortened": False},
        "note": None,
        "model_used": "rf_v3.joblib",
        "explanation_mode": "per-url-shap",
    }


def build(raw_original, **kwargs):
    return build_public_result(
        raw_original=raw_original,
        normalized_original=kwargs.pop("normalized_original", "https://example.com/"),
        destination=kwargs.pop("destination", None),
        destination_analysis=kwargs.pop("destination_analysis", None),
    )


def test_dangerous_brand_impersonation_result():
    r = raw(
        "malicious", "Malicious / Phishing", 99.5, 1.8,
        "BRAND IMPERSONATION RULE", "danger", [],
        host="paypa1.com",
        action="CRITICAL BRAND IMPERSONATION: Link targets protected brand 'paypal' from unauthorized host 'paypa1.com'.",
    )
    data = build(r)
    assert data["verdict"] == {
        "key": "dangerous",
        "label": "Dangerous",
        "summary": "This link appears to impersonate PayPal using a different website.",
    }
    assert data["confidence"] == {"score": 99.5, "unit": "percent"}
    assert data["risk"] == {"score": 99.5, "level": {"key": "critical", "label": "Critical"}, "raw_ml_score": 1.8}
    assert data["why"]["rule"]["fired"] is True
    assert data["why"]["rule"]["name"] == "Brand impersonation"
    assert "PayPal" in data["why"]["rule"]["explanation"]
    assert "paypa1.com" in data["why"]["rule"]["explanation"]
    assert data["why"]["signals"]
    assert "phishing" in data["advice"].lower() or "don't open" in data["advice"].lower()
    assert data["defanged_url"] == "hxxps://example[.]com/"


def test_suspicious_shortener_uses_friendly_signal_text():
    r = raw(
        "suspicious", "Suspicious (hidden destination)", 60.0, 44.0,
        "URL SHORTENER RULE", "warning",
        [
            feature("url_shortened", 1, 0.14),
            feature("domain_length", 6, -0.2),
        ],
        host="bit.ly",
    )
    data = build(r)
    assert data["verdict"]["key"] == "suspicious"
    assert data["verdict"]["label"] == "Suspicious"
    assert data["confidence"]["score"] == 60.0
    assert data["risk"]["level"]["label"] == "High"
    assert data["why"]["rule"]["name"] == "Shortened link"
    titles = [s["title"] for s in data["why"]["signals"]]
    assert "Shortened link hides the destination" in titles
    # Raw feature keys must never leak into plain-English explanations.
    why_json = json.dumps(data["why"])
    for raw_name in RAW_FEATURE_NAMES:
        assert raw_name not in why_json


def test_safe_authority_result_has_reassuring_signals():
    r = raw(
        "safe", "Likely Safe", 19.5, 39.0,
        "AUTHORITY ALLOWLIST RULE", "safe",
        [
            feature("length_url", 43, 0.145),
            feature("domain_length", 15, -0.09),
            feature("qty_tld_url", 2, -0.07),
        ],
        host="youtube.com",
    )
    data = build(r, normalized_original="https://www.youtube.com/watch?v=abc")
    assert data["verdict"]["key"] == "safe"
    assert data["verdict"]["label"] == "Safe"
    assert data["confidence"]["score"] == 80.5
    assert data["risk"]["level"]["label"] == "Low"
    assert data["why"]["rule"]["name"] == "Trusted domain"
    assert "youtube.com" in data["why"]["rule"]["explanation"]
    titles = [s["title"] for s in data["why"]["signals"]]
    assert "Short, simple website name" in titles
    assert "No stacked domain endings" in titles
    assert all("length_url" not in json.dumps(s) for s in data["why"]["signals"])


def test_confidence_never_claims_absolute_certainty():
    r = raw(
        "safe", "Likely Safe", 0.0, 0.0, None, "safe", [],
        host="example.com",
    )
    data = build(r)
    assert data["confidence"] == {"score": 99.9, "unit": "percent"}


def test_private_address_is_not_given_a_fake_score():
    r = raw(
        "not_assessed", "Private / Local Address", None, 47.0,
        "PRIVATE IP RULE", "neutral", [], host="192.168.1.1",
    )
    data = build(r)
    assert data["verdict"]["key"] == "unknown"
    assert data["verdict"]["label"] == "Not assessed"
    assert data["confidence"] is None
    assert data["risk"]["score"] is None
    assert data["risk"]["level"]["label"] == "Not rated"
    assert data["why"]["rule"]["name"] == "Private or local address"
    assert "cannot rate its safety" in data["advice"]


def test_positive_signal_with_zero_value_does_not_make_false_claim():
    r = raw(
        "malicious", "Malicious / Phishing", 99.5, 1.8,
        "BRAND IMPERSONATION RULE", "danger",
        [feature("qty_at_url", 0, 0.5), feature("qty_underline_url", 0, 0.2)],
        host="paypa1.com",
        action="CRITICAL BRAND IMPERSONATION: Link targets protected brand 'paypal' from unauthorized host 'paypa1.com'.",
    )
    data = build(r)
    details = " ".join(s["detail"] for s in data["why"]["signals"])
    assert "0 @" not in details
    assert "contains 0" not in details
    # With no positive model signals, the fallback reflects the fired rule.
    assert data["why"]["signals"][0]["title"] == "A name that imitates PayPal"


DESTINATION = {
    "attempted": True,
    "status": "expanded",
    "final_url": "https://example.com/landing",
    "final_defanged_url": "hxxps://example[.]com/landing",
    "hops": [{"from_host": "bit.ly", "to_host": "example.com", "method": "redirect"}],
    "message": "We followed the redirect without opening the final page.",
}


def test_short_link_to_safe_destination_keeps_original_caution_and_shows_destination():
    original_raw = raw(
        "suspicious", "Suspicious (hidden destination)", 60.0, 44.0,
        "URL SHORTENER RULE", "warning", [feature("url_shortened", 1, 0.1)], host="bit.ly",
    )
    destination_raw = raw(
        "safe", "Likely Safe", 6.2, 6.2, None, "safe",
        [feature("domain_length", 11, -0.24)], host="example.com",
    )
    data = build(
        original_raw,
        normalized_original="https://bit.ly/abc",
        destination=DESTINATION,
        destination_analysis=destination_raw,
    )
    # A safe final page does not downgrade the original shortener rule.
    assert data["verdict"]["key"] == "suspicious"
    assert data["was_expanded"] is True
    assert data["input_url"] == "https://bit.ly/abc"
    assert data["checked_url"] == "https://bit.ly/abc"
    assert data["defanged_url"] == "hxxps://bit[.]ly/abc"
    assert data["why"]["rule"]["name"] == "Shortened link"
    assert data["destination"]["is_primary"] is False
    assert data["destination"]["final_defanged_url"] == "hxxps://example[.]com/landing"
    assessment = data["destination"]["assessment"]
    assert assessment["verdict"]["key"] == "safe"
    assert assessment["risk"]["score"] == 6.2
    assert assessment["why"]["rule"]["fired"] is False
    assert data["original_analysis"] is None


def test_short_link_to_dangerous_destination_escalates_main_verdict():
    original_raw = raw(
        "suspicious", "Suspicious (hidden destination)", 60.0, 44.0,
        "URL SHORTENER RULE", "warning", [feature("url_shortened", 1, 0.1)], host="bit.ly",
    )
    destination_raw = raw(
        "malicious", "Malicious / Phishing", 99.5, 1.8, "BRAND IMPERSONATION RULE", "danger", [],
        host="paypa1.com",
        action="CRITICAL BRAND IMPERSONATION: Link targets protected brand 'paypal' from unauthorized host 'paypa1.com'.",
    )
    destination = dict(DESTINATION, final_url="https://paypa1.com/signin", final_defanged_url="hxxps://paypa1[.]com/signin")
    data = build(
        original_raw,
        normalized_original="https://bit.ly/abc",
        destination=destination,
        destination_analysis=destination_raw,
    )
    assert data["verdict"]["key"] == "dangerous"
    assert data["was_expanded"] is True
    assert data["checked_url"] == "https://paypa1.com/signin"
    assert data["defanged_url"] == "hxxps://paypa1[.]com/signin"
    assert data["original_defanged_url"] == "hxxps://bit[.]ly/abc"
    assert data["why"]["rule"]["name"] == "Brand impersonation"
    assert data["destination"]["is_primary"] is True
    assert data["analysis"]["ioc"]["target_host"] == "paypa1.com"
    assert data["original_analysis"]["ioc"]["target_host"] == "bit.ly"
