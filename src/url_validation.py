"""Input validation and normalisation for links submitted to the checker.

This module only shapes user input for the existing classifier. It does not
extract features or change how the model or the rule layer make decisions.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048

_SCHEME_WITH_AUTHORITY_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_NON_WEB_SCHEME_RE = re.compile(
    r"^(?:javascript|data|file|mailto|tel|ftp|ftps|blob|about|vbscript|"
    r"chrome|view-source|ssh|ws|wss):",
    re.IGNORECASE,
)
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f]")
_EDGE_JUNK = " \t\r\n\u00a0\u200b\u200c\u200d\u2060\ufeff"


class URLValidationError(ValueError):
    """A user-facing validation failure with a stable API error code."""

    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _is_numeric_host(host: str) -> bool:
    """Recognise strict IPv4/IPv6 and legacy numeric IPv4 forms.

    Legacy forms (for example ``2130706433`` or ``0x7f000001``) are accepted
    here so the existing rules can classify them, not rewritten.
    """
    candidate = host.strip("[]")
    if not candidate:
        return False
    try:
        socket.inet_aton(candidate)
        return True
    except OSError:
        pass
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _is_valid_domain(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, UnicodeDecodeError):
        return False

    if len(ascii_host) > 253 or "." not in ascii_host:
        return False

    labels = ascii_host.split(".")
    if any(not label for label in labels):
        return False
    if any(not _HOST_LABEL_RE.match(label) for label in labels):
        return False

    tld = labels[-1]
    if not _TLD_RE.match(tld):
        return False
    return True


def _make_netloc(parsed, host: str, port: int | None) -> str:
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    userinfo = ""
    if "@" in parsed.netloc:
        userinfo = parsed.netloc.rsplit("@", 1)[0] + "@"
    port_part = f":{port}" if port is not None else ""
    return f"{userinfo}{host_part}{port_part}"


def normalize_url(raw) -> str:
    """Validate and normalise a user-supplied web link.

    Rules:
    - surrounding whitespace / invisible edge characters are trimmed;
    - a missing scheme becomes ``https://``;
    - only http and https links are accepted;
    - the scheme and hostname are lowercased;
    - the URL must have a credible public hostname (or numeric host);
    - paths, queries, fragments and ports are otherwise preserved.
    """
    if not isinstance(raw, str):
        raise URLValidationError(
            "INVALID_URL", "The 'url' field must be text.", 400
        )

    text = raw.strip(_EDGE_JUNK)
    if not text:
        raise URLValidationError("EMPTY_URL", "Enter a link to check.", 400)

    if len(text) > MAX_URL_LENGTH:
        raise URLValidationError(
            "URL_TOO_LONG",
            f"That link is too long to check. The limit is {MAX_URL_LENGTH:,} characters.",
            400,
        )

    if _CONTROL_OR_SPACE_RE.search(text):
        raise URLValidationError(
            "INVALID_URL",
            "A link can't contain spaces or line breaks. Paste the address on its own.",
            400,
        )

    if _SCHEME_WITH_AUTHORITY_RE.match(text):
        candidate = text
    elif _NON_WEB_SCHEME_RE.match(text):
        raise URLValidationError(
            "UNSUPPORTED_SCHEME",
            "Only web links starting with http:// or https:// can be checked.",
            400,
        )
    elif text.startswith("//"):
        candidate = "https:" + text
    else:
        candidate = "https://" + text

    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise URLValidationError(
            "INVALID_URL",
            "That doesn't look like a valid web address. Check for typos and try again.",
            400,
        ) from None

    if scheme not in ("http", "https"):
        raise URLValidationError(
            "UNSUPPORTED_SCHEME",
            "Only web links starting with http:// or https:// can be checked.",
            400,
        )
    if not parsed.netloc or not hostname:
        raise URLValidationError(
            "INVALID_URL",
            "That link is missing a website name. Try something like example.com.",
            400,
        )

    host = hostname.lower().rstrip(".")
    if not host or "%" in host:
        raise URLValidationError(
            "INVALID_URL",
            "That doesn't look like a valid website name. Check for typos and try again.",
            400,
        )

    if not (_is_numeric_host(host) or _is_valid_domain(host)):
        raise URLValidationError(
            "INVALID_URL",
            "That doesn't look like a complete web address. Include a domain like example.com.",
            400,
        )

    netloc = _make_netloc(parsed, host, port)
    # An empty path is the same page as "/" and canonicalising it keeps the
    # model's view of a bare domain identical to a copied browser address.
    path = parsed.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parsed.query, parsed.fragment))

    if len(normalized) > MAX_URL_LENGTH:
        raise URLValidationError(
            "URL_TOO_LONG",
            f"That link is too long to check. The limit is {MAX_URL_LENGTH:,} characters.",
            400,
        )
    return normalized


def defang_url(url: str) -> str:
    """Make a URL safe to read or share without creating a live link."""
    text = str(url or "")
    text = re.sub(r"https://", "hxxps://", text, flags=re.IGNORECASE)
    text = re.sub(r"http://", "hxxp://", text, flags=re.IGNORECASE)
    return text.replace(".", "[.]")
