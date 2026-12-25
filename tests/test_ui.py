import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import app as appmod


def test_index_page_has_checker_result_and_trust_sections():
    client = appmod.app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    # Core checker controls and landmarks.
    for marker in (
        'id="check-form"',
        'id="url-input"',
        'id="check-submit"',
        'id="result-region"',
        'id="theme-toggle"',
        'id="recent"',
        'for="url-input"',
        'aria-live="polite"',
        'class="skip-link"',
    ):
        assert marker in html

    # Consumer trust content and sample links.
    for marker in (
        'id="how-it-works"',
        'id="limitations"',
        'id="privacy"',
        'data-example="https://example.com"',
        'data-example="https://paypa1.com/signin"',
        'data-example="http://192.168.1.1/admin"',
        "A second opinion, not a guarantee.",
    ):
        assert marker in html

    # The old SOC dashboard exposed raw feature tables and an inline script;
    # the new page keeps dynamic content out of inline handlers.
    assert "top_features" not in html
    assert "onclick=" not in html
    assert "/static/app.js" in html
    assert "/static/styles.css" in html


def test_static_app_and_styles_are_served():
    client = appmod.app.test_client()

    css = client.get("/static/styles.css")
    assert css.status_code == 200
    css_text = css.get_data(as_text=True)
    assert '[data-theme="dark"]' in css_text
    assert "prefers-reduced-motion" in css_text

    js = client.get("/static/app.js")
    assert js.status_code == 200
    js_text = js.get_data(as_text=True)
    assert "/api/check" in js_text
    assert "sessionStorage" in js_text
    # Result rendering must never create clickable anchors from supplied URLs.
    assert "createElement(\"a\")" not in js_text
    assert "href=" not in js_text
