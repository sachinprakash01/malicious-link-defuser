"""Safely reveal where shortened links and trusted redirect links lead.

Safety model:
- Only known URL shorteners or explicitly trusted redirector hosts are contacted.
- Requests never follow redirects automatically and never read page bodies.
- Only the redirector's ``Location`` header is inspected.
- Any redirect hop that points at a private / local address is never requested
  unless it is itself a named redirector on the allowlist (the final target is
  never fetched).
- One trusted redirector wrapped inside another is handled by reading its
  redirect query parameter directly, with no network request to that wrapper.
- The final destination is only analysed locally by the classifier.
"""
from __future__ import annotations

import time
from urllib.parse import parse_qs, urljoin, urlsplit

import requests

from extract_features import SHORTENERS, parse_host
from url_validation import URLValidationError, defang_url, normalize_url

MAX_REDIRECT_HOPS = 3
REQUEST_TIMEOUT_SECONDS = 1.5
TOTAL_BUDGET_SECONDS = 3.5
USER_AGENT = "MaliciousLinkDefuser/2.0 (safe redirect check; headers only)"


def _host_matches(host: str, domains) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    for domain in domains or ():
        domain = str(domain).lower().rstrip(".")
        if domain and (host == domain or host.endswith("." + domain)):
            return True
    return False


def _is_shortener_host(host: str) -> bool:
    return _host_matches(host, SHORTENERS)


def _host_of(url: str) -> str:
    _, host = parse_host(url)
    return (host or "").rstrip(".")


def _embedded_redirect_target(url: str, redirect_params) -> str | None:
    """Read an absolute redirect target from a query parameter, without network I/O."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if not parsed.query:
        return None
    try:
        params = parse_qs(parsed.query, keep_blank_values=True)
    except Exception:
        return None

    allowed_keys = {str(key).lower() for key in (redirect_params or ())}
    for key, values in params.items():
        if key.lower() not in allowed_keys:
            continue
        for value in values:
            candidate = value.strip()
            if candidate.startswith("//"):
                candidate = "https:" + candidate
            if not candidate.lower().startswith(("http://", "https://")):
                continue
            try:
                return normalize_url(candidate)
            except URLValidationError:
                continue
    return None


def _actionable_redirect(url: str, trusted_hosts, redirect_params) -> tuple[bool, bool, str | None, str]:
    """Return (is_shortener, is_trusted, embedded_target, host) for a candidate hop."""
    host = _host_of(url)
    if not host:
        return False, False, None, ""
    is_shortener = _is_shortener_host(host)
    is_trusted = _host_matches(host, trusted_hosts)
    embedded = None
    if is_trusted:
        embedded = _embedded_redirect_target(url, redirect_params)
    return is_shortener, is_trusted, embedded, host


def _needs_more_work(url: str, trusted_hosts, redirect_params) -> bool:
    is_shortener, is_trusted, embedded, _ = _actionable_redirect(
        url, trusted_hosts, redirect_params
    )
    return is_shortener or (is_trusted and bool(embedded))


def _fetch_redirect_location(url: str, timeout: float) -> tuple[int | None, str | None]:
    """Return ``(status_code, Location header)`` without following redirects.

    HEAD is tried first. A body-less, non-following GET is used only when a
    redirector rejects HEAD or answers HEAD without a Location header.
    Exceptions are deliberately swallowed without their text so a URL from
    the exception can never reach logs.
    """
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    read_timeout = max(0.2, min(REQUEST_TIMEOUT_SECONDS, timeout))
    try:
        response = requests.head(
            url,
            allow_redirects=False,
            timeout=(read_timeout, read_timeout),
            headers=headers,
            stream=True,
        )
    except requests.RequestException:
        return None, None

    status = response.status_code
    location = response.headers.get("Location")
    response.close()

    if status in (405, 501) or (200 <= status < 300 and not location):
        try:
            response = requests.get(
                url,
                allow_redirects=False,
                timeout=(read_timeout, read_timeout),
                headers=headers,
                stream=True,
            )
        except requests.RequestException:
            return None, None
        status = response.status_code
        location = response.headers.get("Location")
        response.close()

    return status, location


def _result(attempted: bool, status: str, message: str | None = None,
            final_url: str | None = None, hops: list | None = None) -> dict:
    hops = hops or []
    return {
        "attempted": attempted,
        "status": status,
        "final_url": final_url,
        "final_defanged_url": defang_url(final_url) if final_url else None,
        "hops": hops,
        "message": message,
    }


def expand_link(url: str, trusted_hosts=(), redirect_params=()) -> dict:
    """Safely expand a short link or trusted redirect URL.

    The caller is responsible for analysing ``final_url`` locally when status is
    ``expanded``. No HTTP request is ever made to a final, non-redirector host.
    """
    try:
        original = normalize_url(url)
    except URLValidationError:
        return _result(False, "not_needed")

    is_shortener, is_trusted, embedded, host = _actionable_redirect(
        original, trusted_hosts, redirect_params
    )
    if not (is_shortener or (is_trusted and embedded)):
        return _result(False, "not_needed")

    started = time.monotonic()
    current = original
    visited = {current}
    hops: list[dict] = []

    for _ in range(MAX_REDIRECT_HOPS + 1):
        is_shortener, is_trusted, embedded, host = _actionable_redirect(
            current, trusted_hosts, redirect_params
        )

        # Trusted redirect wrappers (for example google.com/url?q=...) are
        # decoded directly; the wrapper page is never requested.
        if is_trusted and embedded and embedded != current:
            if embedded in visited:
                return _result(True, "failed", "This link redirects back to itself, so we stopped.", hops=hops)
            visited.add(embedded)
            hops.append({
                "from_host": host,
                "to_host": _host_of(embedded),
                "method": "embedded redirect",
            })
            current = embedded
            if len(hops) >= MAX_REDIRECT_HOPS and _needs_more_work(current, trusted_hosts, redirect_params):
                return _result(True, "not_expanded", "This link redirects too many times to expand safely.")
            continue

        if not is_shortener:
            break

        remaining = TOTAL_BUDGET_SECONDS - (time.monotonic() - started)
        if remaining <= 0.25:
            return _result(True, "failed", "The link took too long to respond, so the destination was not opened.", hops=hops)

        status, location = _fetch_redirect_location(current, remaining)
        if status is None:
            return _result(True, "failed", "We couldn't reach the link to reveal its destination. The final page was not opened.", hops=hops)

        if not location or not (300 <= status < 400):
            if not hops:
                return _result(True, "not_expanded", "This short link did not reveal a destination. The final page was not opened.")
            break

        location = location.strip()
        if not location:
            if not hops:
                return _result(True, "not_expanded", "This short link did not reveal a destination. The final page was not opened.")
            break

        try:
            next_url = normalize_url(urljoin(current, location))
        except URLValidationError:
            return _result(True, "failed", "This link redirects to an address we can't check, so we stopped.", hops=hops)

        if next_url in visited:
            return _result(True, "failed", "This link redirects back to itself, so we stopped.", hops=hops)

        visited.add(next_url)
        hops.append({
            "from_host": host,
            "to_host": _host_of(next_url),
            "method": "redirect",
        })
        current = next_url

        if len(hops) >= MAX_REDIRECT_HOPS and _needs_more_work(current, trusted_hosts, redirect_params):
            return _result(True, "not_expanded", "This link redirects too many times to expand safely.")

    if current == original or not hops:
        return _result(True, "not_expanded", "We couldn't reveal a different destination for this link.")

    return _result(
        True,
        "expanded",
        "We followed the redirect without opening the final page.",
        final_url=current,
        hops=hops,
    )
