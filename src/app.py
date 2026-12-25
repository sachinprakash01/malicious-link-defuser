import os
import sys
import re
import time
import uuid
import socket
import hashlib
import ipaddress
import logging
import unicodedata
import concurrent.futures
from urllib.parse import parse_qs, urlparse
import joblib
import pandas as pd
import tldextract
import shap
from flask import Flask, render_template, request, jsonify, g
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

# Add src folder to sys.path if not present
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extract_features import extract_features, is_ip_host, parse_host
from model_meta import verify_model_meta
from presentation import build_public_result
from redirects import expand_link
from url_validation import URLValidationError, defang_url, normalize_url

APP_VERSION = "2.0.0"
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("linkdefuser")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")

V3_MODEL_PATH = os.path.join(MODELS_DIR, "rf_v3.joblib")
V3_FEATURES_PATH = os.path.join(MODELS_DIR, "v3_features.joblib")
V3_EXPLAINER_PATH = os.path.join(MODELS_DIR, "shap_explainer_v3.joblib")
MODEL_META_PATH = os.path.join(MODELS_DIR, "model_meta.json")

MODEL_USED = "rf_v3.joblib"
EXPLANATION_MODE = "per-url-shap"

# Load the complete v3 artifact set once at startup. No silent baseline fallback.
for _required_model_path in (V3_MODEL_PATH, V3_FEATURES_PATH, V3_EXPLAINER_PATH):
    if not os.path.exists(_required_model_path):
        raise FileNotFoundError(
            f"Required v3 artifact missing: {_required_model_path}. "
            "The app refuses to start without rf_v3, v3_features, and shap_explainer_v3."
        )

verify_model_meta(MODEL_META_PATH)
MODEL = joblib.load(V3_MODEL_PATH)
FEATURE_ORDER = joblib.load(V3_FEATURES_PATH)
SHAP_EXPLAINER = joblib.load(V3_EXPLAINER_PATH)

# Module-level ThreadPoolExecutor for DNS resolution
_dns_executor = concurrent.futures.ThreadPoolExecutor(max_workers=8)

# PSL-aware domain extractor (offline bundled snapshot, memory-only cache to avoid permission errors)
_tld_extractor = tldextract.TLDExtract(cache_dir=False, suffix_list_urls=(), include_psl_private_domains=True)

# Explicit authority allowlist. Suffix matching is applied below, so a host must
# be the allowlisted domain itself or a subdomain of it.
AUTHORITY_DOMAINS = {
    "youtube.com", "youtu.be", "google.com", "google.co.in", "googlevideo.com",
    "googleapis.com", "googleusercontent.com", "gstatic.com",
    "wikipedia.org", "wikimedia.org", "microsoft.com", "microsoftonline.com",
    "live.com", "office.com", "amazon.com", "amazon.in", "amazonaws.com",
    "apple.com", "icloud.com", "netflix.com", "spotify.com",
    "stackoverflow.com", "nytimes.com", "bbc.com", "cnn.com",
    "cloudflare.com", "openai.com", "khanacademy.org", "coursera.org", "w3schools.com",
    "mozilla.org", "apache.org", "python.org", "nih.gov", "cdc.gov", "who.int",
    "case.edu", "yahoo.com", "google.de", "google.com.au"
}

# User-content roots: trust ONLY host == root or "www." + root, never other subdomains
USER_CONTENT_ROOTS = {
    "google.com", "medium.com", "github.com", "microsoft.com", "amazon.com",
    "googleapis.com", "googleusercontent.com", "amazonaws.com"
}

# User-hosted content roots are never treated as a benign authority by themselves.
USER_HOSTED_ROOTS = {
    "google.com", "googleapis.com", "googleusercontent.com", "github.io",
    "blogspot.com", "notion.site", "dropbox.com", "medium.com", "amazonaws.com"
}

# Untrusted hosting platforms: never trusted
UNTRUSTED_HOSTS = {
    "github.io", "blogspot.com", "netlify.app", "vercel.app", "web.app",
    "firebaseapp.com", "pages.dev", "herokuapp.com"
}

# Shared hosting platforms where anyone can publish under a subdomain. These are
# trusted only at the bare domain, never per subdomain, and are treated as
# user-hosted content (see USER_HOSTED_ROOTS).
SHARED_HOSTING_ROOTS = {"amazonaws.com"}

# First-party Google services that are not user-published content. Docs, Drive,
# Sites, Forms and Script stay out of this set because anyone can publish there.
FIRST_PARTY_GOOGLE_HOSTS = {
    f"{service}.google.com"
    for service in ("mail", "accounts", "calendar", "maps", "play", "meet", "news")
}

# Words that point to a login, payment or account lure. A protected brand name
# on an unrelated domain is only rated Dangerous when one of these appears as a
# whole word in the link. Without one it is rated Suspicious (see Branch 3).
LURE_KEYWORDS = frozenset({
    "login", "signin", "verify", "verification", "secure",
    "security", "account", "update", "billing", "payment", "password", "auth",
    "confirm", "unlock", "reset", "wallet", "kyc", "reactivate", "suspend",
    "invoice", "refund", "support", "help", "restore", "recover", "alert",
    "notice", "validate", "access", "unusual", "limited", "suspended",
})


# Raw model score at or above which an allowlist match no longer counts as Safe.
# A new rule threshold, separate from the Safe/Suspicious/Dangerous cut-offs.
ALLOWLIST_OVERRIDE_RAW_SCORE = 90.0


def has_lure_keyword(url: str) -> bool:
    """True when a login, payment or account word appears as a whole token."""
    text = (url or "").lower()
    tokens = set(re.split(r"[^a-z0-9]+", text))
    return bool(tokens & LURE_KEYWORDS) or "sign-in" in text


# Risk may be reduced from the raw ML score by this fixed factor for an
# allowlisted host. The factor is documented in the API response text.
AUTHORITY_RISK_FACTOR = 0.5

# Query parameters commonly used to carry a redirect target.
REDIRECT_PARAMS = {
    "url", "u", "q", "redirect", "redirect_uri", "next", "continue",
    "dest", "target", "goto", "return"
}

# Protected brands and their legitimate registered labels. Aliases cover brand
# infrastructure domains; they are only legitimate when they are the registered
# domain label and the suffix is com or a country-code suffix.
PROTECTED_BRANDS = {
    "google", "youtube", "amazon", "microsoft", "apple", "paypal", "netflix",
    "facebook", "instagram", "whatsapp", "linkedin", "twitter", "telegram",
    "binance", "coinbase", "chase", "wellsfargo", "bankofamerica",
}

BRAND_ALIASES = {
    "google": {"google", "googleapis", "googleusercontent", "googlevideo", "gstatic"},
    "youtube": {"youtube", "youtu"},
    "amazon": {"amazon", "amazonaws"},
    "microsoft": {"microsoft", "microsoftonline", "live", "office"},
    "apple": {"apple", "icloud"},
    "paypal": {"paypal"},
    "netflix": {"netflix"},
    "facebook": {"facebook", "fb"},
    "instagram": {"instagram"},
    "whatsapp": {"whatsapp"},
    "linkedin": {"linkedin"},
    "twitter": {"twitter", "x"},
    "telegram": {"telegram", "t"},
    "binance": {"binance"},
    "coinbase": {"coinbase"},
    "chase": {"chase"},
    "wellsfargo": {"wellsfargo"},
    "bankofamerica": {"bankofamerica"},
}

# Hosts below these suffixes are legitimate brand infrastructure and must not be
# treated as brand impersonation, even when tldextract reports a private suffix.
LEGIT_INFRASTRUCTURE_SUFFIXES = (
    "google.com", "google.org", "googleapis.com", "googleusercontent.com",
    "googlevideo.com", "gstatic.com", "youtube.com", "youtu.be", "amazon.com",
    "amazon.in", "amazonaws.com", "microsoft.com", "microsoftonline.com",
    "live.com", "office.com", "apple.com", "icloud.com", "telegram.org",
    "whatsapp.net",
)

# Common Unicode confusables seen in IDN lookalikes.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ӏ": "l",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
}

FEATURE_DESCRIPTIONS = {
    "qty_dot_url": "Total number of dots in the URL",
    "qty_hyphen_url": "Total number of hyphens in the URL",
    "qty_underline_url": "Total number of underscores in the URL",
    "qty_slash_url": "Total number of forward slashes in the URL",
    "qty_questionmark_url": "Total number of question marks in query string",
    "qty_equal_url": "Total number of equals signs in query parameters",
    "qty_at_url": "Presence / count of '@' symbols (credential obfuscation)",
    "qty_and_url": "Total number of '&' parameter delimiters",
    "qty_exclamation_url": "Total number of exclamation marks in the URL",
    "length_url": "Total character length of the complete URL",
    "qty_tld_url": "Count of recognized Top-Level Domains (TLD stacking)",
    "domain_length": "Character length of the domain/hostname",
    "domain_in_ip": "Direct IP address used instead of hostname (1=yes, 0=no)",
    "qty_params": "Number of query parameters detected",
    "email_in_url": "Embedded email pattern found in URL (1=yes, 0=no)",
    "url_shortened": "URL shortening service detected (1=yes, 0=no)",
}

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates")
)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024
# Trust X-Forwarded-For only behind the hosting proxy (Render sets RENDER=true),
# or when TRUST_PROXY=1 is set explicitly. Otherwise clients could spoof their IP.
if os.environ.get("RENDER") or os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

API_CHECK_RATE_LIMIT = os.environ.get("API_CHECK_RATE_LIMIT", "20 per minute")
LEGACY_CHECK_RATE_LIMIT = os.environ.get("LEGACY_CHECK_RATE_LIMIT", "30 per minute")

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["120 per minute"],
    storage_uri="memory://"
)


def _request_id() -> str:
    rid = getattr(g, "request_id", None)
    if not rid:
        rid = uuid.uuid4().hex[:12]
        g.request_id = rid
    return rid


def _response_meta() -> dict:
    return {"request_id": _request_id(), "model": MODEL_USED, "version": APP_VERSION}


def _api_error(code: str, message: str, status: int):
    body = {
        "ok": False,
        "error": {"code": code, "message": message},
        "meta": _response_meta(),
    }
    return jsonify(body), status


def _retry_after_seconds(error) -> int:
    raw = getattr(error, "retry_after", None)
    if raw is None:
        raw = getattr(error, "reset_at", None)
    try:
        value = int(float(raw))
        return max(1, min(value, 3600))
    except (TypeError, ValueError):
        return 60


@app.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(error):
    # Keep the legacy /check response shape for existing clients.
    if request.path.startswith("/api/"):
        return _api_error(
            "PAYLOAD_TOO_LARGE",
            "The request body is too large. Send a JSON body under 8 KB.",
            413,
        )
    return jsonify({"error": "Request body too large"}), 413


@app.errorhandler(429)
def handle_rate_limited(error):
    retry_after = _retry_after_seconds(error)
    if request.path.startswith("/api/"):
        response, status = _api_error(
            "RATE_LIMITED",
            "Too many checks from this connection. Please wait a minute and try again.",
            429,
        )
    else:
        response, status = jsonify({
            "error": "Too many requests. Please wait a minute and try again."
        }), 429
    response.headers["Retry-After"] = str(retry_after)
    return response, status


@app.errorhandler(404)
def handle_not_found(error):
    if request.path.startswith("/api/"):
        return _api_error("NOT_FOUND", "That API endpoint does not exist.", 404)
    return error.get_response()


@app.errorhandler(405)
def handle_method_not_allowed(error):
    if request.path.startswith("/api/"):
        return _api_error("METHOD_NOT_ALLOWED", "That HTTP method is not allowed for this endpoint.", 405)
    return error.get_response()


def hash_url(url: str) -> str:
    """SHA-256 fingerprint of the URL for SOC threat intelligence cross-referencing."""
    return hashlib.sha256(url.encode()).hexdigest()


def normalize_ip_host(host: str):
    """Return a canonical IP string for decimal/hex/octal/short IPv4 or IPv6."""
    if not host:
        return None
    candidate = host.strip().strip("[]")
    if not candidate:
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(candidate))
    except (OSError, socket.error):
        pass
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def is_private_ip(host: str) -> bool:
    """Checks if host is a private, loopback, or link-local IP address."""
    normalized = normalize_ip_host(host)
    if not normalized:
        return False
    ip = ipaddress.ip_address(normalized)
    return ip.is_private or ip.is_loopback or ip.is_link_local


def is_obfuscated_ip(host: str) -> bool:
    """True for an IPv4 host not written as a strict dotted-quad decimal form."""
    normalized = normalize_ip_host(host)
    if not normalized:
        return False
    ip = ipaddress.ip_address(normalized)
    if ip.version != 4:
        return False
    strict = re.fullmatch(
        r"(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}",
        host.strip(),
    )
    return strict is None


def get_root_domain(host: str) -> str:
    """Extracts registered root domain using tldextract with PSL private domains."""
    if not host:
        return ""
    if is_ip_host(host):
        return host.lower()
    ext = _tld_extractor(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower().rstrip(".")
    if ext.suffix:
        return ext.suffix.lower().rstrip(".")
    return host.lower().rstrip(".")


def _decode_label(label: str) -> str:
    """Decode a punycode label; return the original on failure."""
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except (UnicodeError, UnicodeDecodeError):
            return label
    return label


def _normalize_label(label: str) -> str:
    """Apply Unicode compatibility, confusable, and digit/letter normalization."""
    label = unicodedata.normalize("NFKC", label).lower()
    label = "".join(CONFUSABLES.get(ch, ch) for ch in label)
    label = label.replace("rn", "m")
    for source, target in (("1", "l"), ("0", "o"), ("3", "e"), ("5", "s")):
        label = label.replace(source, target)
    return label


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 1:
        return 2
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + (ca != cb),
                )
            )
        previous = current
    return previous[-1]


def _brand_for_label(label: str):
    """Return (brand, exact) when a label is or resembles a protected brand."""
    decoded = _decode_label(label)
    normalized = _normalize_label(decoded)
    exact = decoded.lower() == normalized
    for brand, aliases in BRAND_ALIASES.items():
        if normalized in aliases:
            return brand, exact
    # Fuzzy matching is limited to labels of at least five characters that start
    # with the brand's first letter. Shorter labels and unrelated initials create
    # too many collisions with ordinary words (for example "case" vs "chase" and
    # "finance" vs "binance"). Digit homoglyphs are handled by the alias pass
    # above because normalization has already mapped them to letters.
    for brand in PROTECTED_BRANDS:
        if len(normalized) < 5 or len(brand) < 5:
            continue
        if normalized[0] != brand[0]:
            continue
        if _edit_distance(normalized, brand) <= 1:
            return brand, False
    return None, False


def _is_com_or_country_suffix(suffix: str) -> bool:
    if not suffix:
        return False
    if suffix == "com":
        return True
    return any(len(part) == 2 and part.isalpha() for part in suffix.split("."))


def _has_redirect_target(query: str) -> bool:
    if not query:
        return False
    try:
        params = parse_qs(query, keep_blank_values=True)
    except Exception:
        return False
    for key, values in params.items():
        if key.lower() not in REDIRECT_PARAMS:
            continue
        for value in values:
            candidate = value.strip().lower()
            if candidate.startswith(("http://", "https://", "//")):
                return True
    return False


def check_brand_impersonation(host: str, root_domain: str):
    """Detect protected-brand lookalikes and impersonation in host labels."""
    if not host:
        return False, None
    host = host.lower().rstrip(".")

    # Legitimate brand infrastructure is never impersonation.
    for suffix in LEGIT_INFRASTRUCTURE_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return False, None

    # Explicitly allowlisted domains take precedence over lookalike heuristics.
    for allowed in AUTHORITY_DOMAINS:
        if host == allowed or host.endswith("." + allowed):
            return False, None

    ext = _tld_extractor(host)
    label = (ext.domain or "").lower()
    suffix = (ext.suffix or "").lower()

    if label:
        brand, exact = _brand_for_label(label)
        if brand and exact and _is_com_or_country_suffix(suffix):
            return False, None

    for token in re.split(r"[.\-_]", host.lower()):
        if not token:
            continue
        brand, _ = _brand_for_label(token)
        if brand:
            return True, brand

    return False, None


def _host_matches_suffix(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def is_user_content_host(host: str) -> bool:
    """True for hosts where users can publish arbitrary content."""
    if not host:
        return False
    host = host.lower().rstrip(".")
    if host in FIRST_PARTY_GOOGLE_HOSTS:
        return False
    if any(_host_matches_suffix(host, root) for root in USER_HOSTED_ROOTS):
        return True
    return any(_host_matches_suffix(host, untrusted) for untrusted in UNTRUSTED_HOSTS)


def is_trusted(host: str, root_domain: str, query: str = "") -> bool:
    """
    Checks if a host/domain is on the explicit authority allowlist and does not
    carry an obvious redirect target.
    """
    if not host:
        return False
    host = host.lower().rstrip(".")
    root_domain = root_domain.lower().rstrip(".")

    if _has_redirect_target(query):
        return False

    if host in FIRST_PARTY_GOOGLE_HOSTS:
        return True

    # Untrusted hosting platforms are never trusted.
    for untrusted in UNTRUSTED_HOSTS:
        if _host_matches_suffix(host, untrusted) or root_domain == untrusted:
            return False

    # For user content roots, trust ONLY apex or www subdomain.
    for content_root in USER_CONTENT_ROOTS:
        if _host_matches_suffix(host, content_root):
            return host == content_root or host == f"www.{content_root}"

    # Explicit allowlist only; no blanket .gov/.edu suffix trust.
    return any(_host_matches_suffix(host, allowed) for allowed in AUTHORITY_DOMAINS)


def resolve_dns(host: str):
    """Performs rapid non-blocking DNS resolution with 0.8s timeout using ThreadPoolExecutor."""
    try:
        future = _dns_executor.submit(socket.gethostbyname_ex, host)
        ips = future.result(timeout=0.8)[2]
        return True, ips[0] if ips else "Resolved"
    except Exception:
        return False, "Unresolved / Inactive"


def get_prediction_result(url: str):
    """
    Evaluates URL using the preloaded Random Forest model and hybrid threat intelligence.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    url = url.strip()
    if not url:
        raise ValueError("URL cannot be empty")

    if len(url) > 2048:
        raise ValueError("URL length exceeds 2048 characters")

    # 1. Parse URL & Anatomy safely using parse_host
    parsed, host = parse_host(url)
    if not host:
        raise ValueError("URL has an empty or invalid hostname")

    host = host.rstrip(".")
    root_domain = get_root_domain(host)

    # 2. Extract 16 lexical features & run the v3 Random Forest
    feats = extract_features(url)
    X = pd.DataFrame([[feats[f] for f in FEATURE_ORDER]], columns=FEATURE_ORDER)

    pred = int(MODEL.predict(X)[0])
    raw_ml_proba = float(MODEL.predict_proba(X)[0][1])
    raw_ml_score = round(raw_ml_proba * 100, 1)

    # Per-URL SHAP is mandatory; the explainer is required at startup.
    sv = SHAP_EXPLAINER.shap_values(X)
    if hasattr(sv, "shape") and len(sv.shape) == 3:
        phish_sv = sv[0, :, 1]
    elif isinstance(sv, list) and len(sv) == 2:
        phish_sv = sv[1][0]
    else:
        phish_sv = sv[0]

    all_features_sorted = sorted(
        [
            {
                "name": f,
                "value": feats.get(f, 0),
                "shap_value": round(float(phish_sv[i]), 4),
                "direction": "phishing" if phish_sv[i] > 0 else "safe",
                "description": FEATURE_DESCRIPTIONS.get(f, ""),
            }
            for i, f in enumerate(FEATURE_ORDER)
        ],
        key=lambda x: abs(x["shap_value"]),
        reverse=True,
    )
    top_features = all_features_sorted[:5]
    all_features = all_features_sorted

    # 3. IP and DNS resolution
    normalized_ip = normalize_ip_host(host)
    is_ip = normalized_ip is not None
    if is_ip:
        resolved, dns_ip = True, normalized_ip
    else:
        resolved, dns_ip = resolve_dns(host)

    anatomy = {
        "scheme": (parsed.scheme or "http").upper() if parsed else "HTTP",
        "netloc": parsed.netloc if parsed else host,
        "root_domain": root_domain,
        "path": (parsed.path if parsed else "") or "/",
        "query": (parsed.query if parsed else "") or "(none)",
        "is_ip": is_ip,
        "is_shortened": bool(feats.get("url_shortened", 0)),
        "dns_status": f"Active ({dns_ip})" if resolved else "Unresolved / Inactive",
    }

    # 4. Rule evaluation & Defusal Intelligence
    is_impersonation, target_brand = check_brand_impersonation(host, root_domain)
    is_authority = is_trusted(host, root_domain, parsed.query if parsed else "")

    is_defused = False
    defuser_status = "standard"
    rule_override = None

    # Branch 1: Private/loopback/link-local -> neutral, no public-internet claim.
    if is_private_ip(host):
        rule_override = "PRIVATE IP RULE"
        verdict = "Private / Local Address"
        risk_score = None
        threat_class = "Private / Local Network Address"
        defuser_status = "neutral"
        defuser_action = (
            f"INTERNAL IP DETECTED: Address '{host}' is a non-routable private or local address. "
            "No public-internet assessment was performed."
        )
        mitre = {
            "id": "N/A",
            "name": "N/A",
            "tactic": "N/A"
        }
        triage = {
            "action": "INTERNAL ONLY",
            "badge": "neutral",
            "summary": "Private/local address; no public-internet assessment performed."
        }

    # Branch 2: Obfuscated public numeric host.
    elif is_obfuscated_ip(host):
        rule_override = "OBFUSCATED IP RULE"
        verdict = "Obfuscated IP host"
        risk_score = max(raw_ml_score, 75.0)
        threat_class = "Obfuscated Numeric Host"
        defuser_status = "warning"
        defuser_action = (
            f"OBFUSCATED NUMERIC HOST: Address '{host}' is a non-canonical numeric IP form. "
            "Normalize and inspect before permitting access."
        )
        mitre = {
            "id": "T1027",
            "name": "Obfuscated Files or Information",
            "tactic": "Defense Evasion"
        }
        triage = {
            "action": "INSPECT & ISOLATE",
            "badge": "warning",
            "summary": "Obfuscated numeric host; inspect in sandbox before permitting access."
        }

    # Branch 3a: Brand name in an unrelated domain, with no login/payment wording
    elif is_impersonation and not has_lure_keyword(url):
        rule_override = "BRAND NAME RULE"
        verdict = "Suspicious"
        # Capped below the "critical" band: the brand word alone is not proof of phishing.
        risk_score = min(max(raw_ml_score, 65.0), 74.9)
        threat_class = "Brand Name in Domain"
        defuser_status = "warning"
        defuser_action = (
            f"BRAND NAME IN DOMAIN: domain '{root_domain}' contains the protected brand '{target_brand}' "
            "but is not an official domain for it. No login or payment wording was found. "
            "Verify the site before trusting it."
        )
        mitre = {
            "id": "T1656",
            "name": "Impersonation",
            "tactic": "Defense Evasion"
        }
        triage = {
            "action": "VERIFY SITE",
            "badge": "warning",
            "summary": "Brand name in an unrelated domain; confirm it is the real site before trusting it."
        }

    # Branch 3b: Brand Impersonation with login, payment or account wording
    elif is_impersonation:
        rule_override = "BRAND IMPERSONATION RULE"
        verdict = "Malicious / Phishing"
        risk_score = 99.5
        threat_class = "Credential Harvesting / Brand Spoofing"
        defuser_action = (
            f"CRITICAL BRAND IMPERSONATION: Link targets protected brand '{target_brand.capitalize()}' "
            f"from unauthorized host '{root_domain}'. Highly malicious phishing lure."
        )
        defuser_status = "danger"
        mitre = {
            "id": "T1656",
            "name": "Impersonation",
            "tactic": "Defense Evasion"
        }
        triage = {
            "action": "BLOCK & SINKHOLE",
            "badge": "danger",
            "summary": "Block at perimeter firewall and secure email gateway immediately. Quarantine incoming sessions."
        }

    # Branch 4: Public IP Host
    elif is_ip:
        rule_override = "PUBLIC IP RULE"
        verdict = "Suspicious"
        risk_score = max(raw_ml_score, 65.0)
        threat_class = "Public Direct IP Host"
        defuser_status = "warning"
        defuser_action = (
            "SUSPICIOUS DIRECT IP HOST: Target uses an explicit public IP address rather than a domain name, "
            "a classic evasion technique used in credential harvesters."
        )
        mitre = {
            "id": "T1584.004",
            "name": "Compromise Infrastructure: Server",
            "tactic": "Resource Development"
        }
        triage = {
            "action": "INSPECT & ISOLATE",
            "badge": "warning",
            "summary": "Direct public IP host bypasses standard domain reputation filters. Inspect in sandbox."
        }

    # Branch 5a: Allowlisted host, but the model is highly confident it is phishing
    elif is_authority and raw_ml_score >= ALLOWLIST_OVERRIDE_RAW_SCORE:
        rule_override = "AUTHORITY ALLOWLIST RULE"
        verdict = "Suspicious"
        risk_score = min(raw_ml_score, 74.9)
        threat_class = "Allowlisted Host With High Model Score"
        defuser_status = "warning"
        defuser_action = (
            f"ALLOWLIST CONFLICT: Domain '{root_domain}' is on the allowlist, but the model score "
            f"({raw_ml_score}%) is very high. The allowlist does not reduce risk here. Verify before trusting."
        )
        mitre = {
            "id": "T1566",
            "name": "Phishing",
            "tactic": "Initial Access"
        }
        triage = {
            "action": "VERIFY SITE",
            "badge": "warning",
            "summary": "Allowlisted domain with a very high model score; confirm the exact address before trusting it."
        }

    # Branch 5: Known-domain allowlist
    elif is_authority:
        rule_override = "AUTHORITY ALLOWLIST RULE"
        verdict = "Likely Safe"
        risk_score = round(raw_ml_score * AUTHORITY_RISK_FACTOR, 1)
        threat_class = "Known-domain allowlist match"
        is_defused = (raw_ml_score >= 50.0)
        defuser_status = "safe"
        defuser_action = (
            f"KNOWN-DOMAIN ALLOWLIST: Domain '{root_domain}' matches the explicit allowlist "
            "and no redirect parameters were detected. "
            f"Risk was reduced from the raw ML score ({raw_ml_score}%) by the fixed factor "
            f"{AUTHORITY_RISK_FACTOR}."
        )
        mitre = {
            "id": "BENIGN",
            "name": "Known-domain allowlist match",
            "tactic": "Legitimate Traffic"
        }
        triage = {
            "action": "PERMIT / ALLOWLISTED",
            "badge": "safe",
            "summary": "Matches known-domain allowlist; no redirect params detected."
        }

    # Branch 6a: User-hosted page with login/payment wording and a very high model score
    elif is_user_content_host(host) and raw_ml_score >= ALLOWLIST_OVERRIDE_RAW_SCORE and has_lure_keyword(url):
        rule_override = "USER-HOSTED CONTENT RULE"
        verdict = "Malicious / Phishing"
        risk_score = raw_ml_score
        threat_class = "Credential Harvesting on User-Hosted Page"
        defuser_status = "danger"
        defuser_action = (
            f"USER-HOSTED LOGIN LURE: Host '{root_domain}' lets anyone publish pages, the link contains "
            f"login or payment wording, and the model score is very high ({raw_ml_score}%)."
        )
        mitre = {
            "id": "T1566",
            "name": "Phishing",
            "tactic": "Initial Access"
        }
        triage = {
            "action": "BLOCK & SINKHOLE",
            "badge": "danger",
            "summary": "Do not open. Login wording on a user-hosted page with a very high model score."
        }

    # Branch 6: User-hosted content
    elif is_user_content_host(host):
        rule_override = "USER-HOSTED CONTENT RULE"
        verdict = "Unverified / User-Hosted Content"
        risk_score = max(raw_ml_score, 30.0)
        threat_class = "User-Hosted Content"
        defuser_status = "warning"
        defuser_action = (
            "USER-HOSTED CONTENT: The host allows users to publish arbitrary content. "
            "The domain reputation does not vouch for this specific path or page."
        )
        mitre = {
            "id": "T1204.001",
            "name": "User Execution: Malicious Link",
            "tactic": "Execution"
        }
        triage = {
            "action": "INSPECT CONTENT",
            "badge": "warning",
            "summary": "User-hosted content; inspect the specific page before permitting access."
        }

    # Branch 7: Shortened URL
    elif feats.get("url_shortened", 0) == 1:
        rule_override = "URL SHORTENER RULE"
        verdict = "Suspicious (hidden destination)"
        risk_score = max(raw_ml_score, 60.0)
        threat_class = "Obfuscated Redirector"
        defuser_action = (
            "HIGH RISK OBFUSCATION: URL shortening service detected. The true domain, destination path, "
            "and payload are concealed from pre-click inspection."
        )
        defuser_status = "warning"
        mitre = {
            "id": "T1027",
            "name": "Obfuscated Files or Information",
            "tactic": "Defense Evasion"
        }
        triage = {
            "action": "EXPAND & INSPECT",
            "badge": "warning",
            "summary": "Do not deliver to end users without expanding the underlying destination address in sandbox."
        }

    # Branch 8: Default Lexical Random Forest Evaluation
    else:
        verdict = "Malicious / Phishing" if pred == 1 else "Likely Safe"
        risk_score = raw_ml_score
        threat_class = "Lexical Anomaly Suspect" if pred == 1 else "Standard Benign Web Link"
        defuser_status = "danger" if pred == 1 else "safe"
        defuser_action = (
            f"LEXICAL ML CLASSIFICATION: Analyzed 16 structural signals across the Random Forest ensemble. "
            f"Calculated threat probability: {raw_ml_score}%."
        )
        mitre = {
            "id": "T1204.001" if pred == 1 else "BENIGN",
            "name": "User Execution: Malicious Link" if pred == 1 else "Clean Unknown Traffic",
            "tactic": "Execution" if pred == 1 else "Permitted Traffic"
        }
        triage = {
            "action": "BROWSER ISOLATION (RBI)" if pred == 1 else "PERMIT WITH MONITORING",
            "badge": "danger" if pred == 1 else "safe",
            "summary": "Render in isolated sandbox before presenting to users." if pred == 1 else "Standard unrated link; permit with normal audit logging."
        }

    ioc = {
        "defanged_url": defang_url(url),
        "sha256": hash_url(url),
        "target_host": host,
        "root_domain": root_domain,
        "dns_resolution": dns_ip if resolved else "Unresolved / Inactive",
    }

    # Level field for diagnostic tests
    level = "not_assessed" if is_private_ip(host) else ("safe" if defuser_status == "safe" else ("malicious" if defuser_status == "danger" else "suspicious"))

    return {
        "url": url,
        "level": level,
        "verdict": verdict,
        "risk_score": risk_score,
        "raw_ml_score": raw_ml_score,
        "rule_override": rule_override,
        "threat_class": threat_class,
        "is_defused": is_defused,
        "defuser_status": defuser_status,
        "defuser_action": defuser_action,
        "is_authority": is_authority,
        "is_impersonation": is_impersonation,
        "mitre": mitre,
        "triage": triage,
        "ioc": ioc,
        "top_features": top_features,
        "all_features": all_features,
        "anatomy": anatomy,
        "note": None,
        "model_used": MODEL_USED,
        "explanation_mode": EXPLANATION_MODE,
    }


def _host_for_audit(url: str) -> str:
    """Return only the hostname for privacy-safe audit logs."""
    try:
        _, host = parse_host(url)
    except Exception:
        return "-"
    return (host or "-").rstrip(".")[:253] or "-"


def _set_audit(outcome: str, normalized: str | None = None,
               verdict: str | None = None, rule: str | None = None,
               error_code: str | None = None) -> None:
    """Attach non-URL-identifying fields for the after-request log line."""
    fields = {"outcome": outcome}
    if normalized:
        fields["url_id"] = hash_url(normalized)[:12]
        fields["host"] = _host_for_audit(normalized)
    if verdict:
        fields["verdict"] = verdict
    if rule:
        fields["rule"] = rule
    if error_code:
        fields["error_code"] = error_code
    g.audit = fields


def _run_check(normalized_url: str) -> dict:
    """Run the existing classifier and safely enrich it with redirect context.

    The classifier and rule layer are called exactly as before. Redirect
    expansion never follows a redirect automatically and never fetches a final
    destination page; it only inspects redirector headers/query parameters.
    """
    original_analysis = get_prediction_result(normalized_url)
    destination = expand_link(
        normalized_url,
        trusted_hosts=AUTHORITY_DOMAINS,
        redirect_params=REDIRECT_PARAMS,
    )
    destination_analysis = None

    if destination.get("status") == "expanded" and destination.get("final_url"):
        final_url = destination["final_url"]
        if final_url == normalized_url:
            destination = {
                "attempted": True,
                "status": "not_expanded",
                "final_url": None,
                "final_defanged_url": None,
                "hops": [],
                "message": "The link did not reveal a different destination.",
            }
        else:
            try:
                destination_analysis = get_prediction_result(final_url)
            except ValueError:
                destination = {
                    **destination,
                    "status": "failed",
                    "final_url": None,
                    "final_defanged_url": None,
                    "message": "The redirect led to an address we could not check, so the final page was not assessed.",
                }

    return {
        "original_analysis": original_analysis,
        "destination": destination,
        "destination_analysis": destination_analysis,
    }


@app.before_request
def _begin_request():
    g.request_id = uuid.uuid4().hex[:12]
    g.request_started = time.perf_counter()


@app.after_request
def _finish_request(response):
    path = request.path
    is_check = path == "/check" or path.startswith("/api/")
    is_health_error = path == "/health" and response.status_code >= 400
    if is_check or is_health_error:
        audit = dict(getattr(g, "audit", None) or {})
        if not audit:
            audit = {
                "outcome": "rate_limited" if response.status_code == 429 else "error",
                "error_code": str(response.status_code),
            }
        started = getattr(g, "request_started", None)
        duration_ms = (time.perf_counter() - started) * 1000 if started else 0.0
        logger.info(
            "check request_id=%s route=%s method=%s status=%s outcome=%s "
            "url_id=%s host=%s verdict=%s rule=%s error_code=%s duration_ms=%.1f",
            _request_id(),
            path,
            request.method,
            response.status_code,
            audit.get("outcome", "-"),
            audit.get("url_id", "-"),
            audit.get("host", "-"),
            audit.get("verdict", "-"),
            audit.get("rule", "-"),
            audit.get("error_code", "-"),
            duration_ms,
        )
    return response


@app.route("/")
def index():
    return render_template("index.html", app_version=APP_VERSION)


@app.route("/health")
@limiter.exempt
def health():
    loaded = all(value is not None for value in (MODEL, FEATURE_ORDER, SHAP_EXPLAINER))
    body = {
        "status": "ok" if loaded else "degraded",
        "model_loaded": bool(loaded),
        "model": MODEL_USED,
        "version": APP_VERSION,
    }
    return jsonify(body), 200 if loaded else 503


@app.route("/api/check", methods=["POST"])
@limiter.limit(API_CHECK_RATE_LIMIT)
def api_check():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        _set_audit("invalid", error_code="INVALID_REQUEST")
        return _api_error(
            "INVALID_REQUEST",
            'Send a JSON body like {"url": "https://example.com"}.',
            400,
        )

    try:
        normalized_url = normalize_url(data.get("url"))
    except URLValidationError as exc:
        _set_audit("invalid", error_code=exc.code)
        return _api_error(exc.code, exc.message, exc.status)

    url_id = hash_url(normalized_url)[:12]
    try:
        outcome = _run_check(normalized_url)
        payload = build_public_result(
            raw_original=outcome["original_analysis"],
            normalized_original=normalized_url,
            destination=outcome["destination"],
            destination_analysis=outcome["destination_analysis"],
        )
    except Exception as exc:
        _set_audit("error", normalized=normalized_url, error_code="ANALYSIS_FAILED")
        logger.error(
            "analysis_failed request_id=%s url_id=%s error_type=%s",
            _request_id(), url_id, type(exc).__name__,
        )
        return _api_error(
            "ANALYSIS_FAILED",
            "We couldn't check that link right now. Please try again shortly.",
            500,
        )

    _set_audit(
        "checked",
        normalized=normalized_url,
        verdict=payload["verdict"]["key"],
        rule=outcome["original_analysis"].get("rule_override") or "none",
    )
    return jsonify({
        "ok": True,
        "data": payload,
        "meta": _response_meta(),
    }), 200


@app.route("/check", methods=["POST"])
@limiter.limit(LEGACY_CHECK_RATE_LIMIT)
def check():
    """Legacy raw-result endpoint kept for existing clients.

    New integrations should use POST /api/check, which returns friendly labels,
    stable error codes, and redirect context.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        _set_audit("invalid", error_code="INVALID_REQUEST")
        return jsonify({"error": "Invalid request"}), 400

    try:
        normalized_url = normalize_url(data.get("url"))
    except URLValidationError as exc:
        _set_audit("invalid", error_code=exc.code)
        return jsonify({"error": "Invalid request"}), 400

    url_id = hash_url(normalized_url)[:12]
    try:
        outcome = _run_check(normalized_url)
        payload = build_public_result(
            raw_original=outcome["original_analysis"],
            normalized_original=normalized_url,
            destination=outcome["destination"],
            destination_analysis=outcome["destination_analysis"],
        )
        result = payload["analysis"]
    except Exception as exc:
        _set_audit("error", normalized=normalized_url, error_code="ANALYSIS_FAILED")
        logger.error(
            "analysis_failed request_id=%s url_id=%s error_type=%s",
            _request_id(), url_id, type(exc).__name__,
        )
        return jsonify({"error": "Analysis failed"}), 500

    _set_audit(
        "checked",
        normalized=normalized_url,
        verdict=payload["verdict"]["key"],
        rule=result.get("rule_override") or "none",
    )
    return jsonify(result)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    logger.info("Starting Malicious Link Defuser on http://127.0.0.1:%s", port)
    app.run(host="0.0.0.0", port=port, debug=False)
