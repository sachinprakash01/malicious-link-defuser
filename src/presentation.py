"""Turn raw classifier output into plain-English, user-facing results.

Nothing in this module changes a prediction. It only labels the result, derives
a confidence and risk level, and translates rule / SHAP signals into language a
non-technical person can act on. Raw feature names are intentionally never
returned in the ``why`` section.
"""
from __future__ import annotations

import re

from url_validation import defang_url

BRAND_NAMES = {
    "google": "Google",
    "youtube": "YouTube",
    "amazon": "Amazon",
    "microsoft": "Microsoft",
    "apple": "Apple",
    "paypal": "PayPal",
    "netflix": "Netflix",
    "facebook": "Facebook",
    "instagram": "Instagram",
    "whatsapp": "WhatsApp",
    "linkedin": "LinkedIn",
    "twitter": "Twitter",
    "telegram": "Telegram",
    "binance": "Binance",
    "coinbase": "Coinbase",
    "chase": "Chase",
    "wellsfargo": "Wells Fargo",
    "bankofamerica": "Bank of America",
}

LEVEL_COPY = {
    "safe": {
        "key": "safe",
        "label": "Safe",
        "summary": "No strong warning signs were found in this link.",
    },
    "suspicious": {
        "key": "suspicious",
        "label": "Suspicious",
        "summary": "Some warning signs were found. Be careful before opening this link.",
    },
    "malicious": {
        "key": "dangerous",
        "label": "Dangerous",
        "summary": "This link shows strong signs of a phishing or impersonation attempt.",
    },
    "not_assessed": {
        "key": "unknown",
        "label": "Not assessed",
        "summary": "This is a private or local address, so it cannot be checked like a public link.",
    },
}

RULE_NAMES = {
    "PRIVATE IP RULE": "Private or local address",
    "OBFUSCATED IP RULE": "Hidden numeric address",
    "BRAND IMPERSONATION RULE": "Brand impersonation",
    "BRAND NAME RULE": "Brand name in domain",
    "PUBLIC IP RULE": "Direct IP address",
    "AUTHORITY ALLOWLIST RULE": "Trusted domain",
    "USER-HOSTED CONTENT RULE": "User-hosted page",
    "URL SHORTENER RULE": "Shortened link",
}

ADVICE = {
    "dangerous": "Don't open this link or enter any details. Delete it, or report it as phishing if it arrived by message or email.",
    "suspicious": "Don't enter passwords, card numbers, or codes from this link. If you need to reach the organisation, type its official address yourself.",
    "safe": "No red flags stood out, but this is not a guarantee. Check that the address matches who sent it before you enter personal details.",
    "unknown": "This is a private or local network address rather than a public website. This tool cannot rate its safety.",
}

RULE_ADVICE = {
    "BRAND IMPERSONATION RULE": "Don't open this link. If it claims to be a company you use, open that company's app or type its official address yourself.",
    "BRAND NAME RULE": "Before you trust this site, make sure it is the official one. If you are unsure, type the company's address yourself.",
}


def _brand_from_analysis(raw: dict) -> str | None:
    action = raw.get("defuser_action") or ""
    match = re.search(r"protected brand '([^']+)'", action)
    if not match:
        return None
    key = match.group(1).strip().lower()
    return BRAND_NAMES.get(key, key.capitalize())


def _rule_copy(raw: dict) -> dict:
    rule = raw.get("rule_override")
    root = (raw.get("ioc") or {}).get("root_domain") or (raw.get("anatomy") or {}).get("root_domain") or "this website"
    host = (raw.get("ioc") or {}).get("target_host") or (raw.get("anatomy") or {}).get("netloc") or root

    if not rule:
        return {
            "fired": False,
            "name": "No special rule matched",
            "explanation": "The machine-learning model made this call from the overall structure of the link.",
        }

    name = RULE_NAMES.get(rule, "Safety rule")
    if rule == "BRAND IMPERSONATION RULE":
        brand = _brand_from_analysis(raw) or "a well-known brand"
        explanation = (
            f"The address is made to look like {brand}, but the page is hosted on {root}. "
            f"Official {brand} links do not normally use this domain."
        )
    elif rule == "BRAND NAME RULE":
        brand = _brand_from_analysis(raw) or "a well-known brand"
        explanation = (
            f"The domain {root} contains the name {brand}, but it is not an official {brand} domain. "
            "Unrelated sites often use brand names, so this alone does not prove the link is harmful."
        )
    elif rule == "OBFUSCATED IP RULE":
        explanation = (
            f"The link uses an unusual numeric form ({host}) instead of a normal website name. "
            "Browsers still read it as a numeric address, which can disguise where it leads."
        )
    elif rule == "PUBLIC IP RULE":
        explanation = (
            f"The link goes straight to the numeric address {host} rather than a named website. "
            "Most public services use a domain name, so this is unusual."
        )
    elif rule == "AUTHORITY ALLOWLIST RULE":
        explanation = (
            f"{root} is on our list of well-known domains, and no redirect trick was found in the link. "
            "The risk score was reduced for this reason."
        )
    elif rule == "USER-HOSTED CONTENT RULE":
        explanation = (
            f"{root} lets anyone publish pages. A trustworthy domain name does not guarantee that "
            "this particular page is safe."
        )
    elif rule == "URL SHORTENER RULE":
        explanation = (
            "This is a link-shortening address, so the site you see is not the site you will land on. "
            "Until the destination is known, treat the link with caution."
        )
    elif rule == "PRIVATE IP RULE":
        explanation = (
            f"{host} is a private or local network address. It is not a public website, "
            "so this tool did not rate its safety."
        )
    else:
        explanation = "An additional safety rule matched this link."

    return {"fired": True, "name": name, "explanation": explanation}


def _signal_text(feature: dict, host: str, positive: bool) -> dict | None:
    """Translate one model signal into plain English.

    Returns None when the signal's value does not support an honest statement
    (for example, a feature with value 0 pushing the score up). This avoids
    telling someone a link "contains 0 @ symbols" or that a 40-character link
    is "unusually long".
    """
    name = feature.get("name", "")
    value = feature.get("value", 0)
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None

    if positive:
        if name == "qty_dot_url" and value >= 3:
            return _sig("Lots of dots in the address",
                        f"The link contains {value} dots. Extra dots can make a fake address look like part of a real website.")
        if name == "qty_hyphen_url" and value >= 2:
            return _sig("Hyphens in the link",
                        f"The link contains {value} hyphens. Phishing links often use hyphens to imitate official login pages.")
        if name == "qty_hyphen_url" and value == 1:
            return _sig("A hyphen in the link",
                        "The link contains a hyphen, a common ingredient in look-alike domain names.")
        if name == "qty_underline_url" and value > 0:
            return _sig("Underscores in the link",
                        f"The link contains {value} underscore(s). Unusual punctuation can make an address harder to read.")
        if name == "qty_slash_url" and value >= 4:
            return _sig("A long or complicated path",
                        f"The link has {value} slashes, which can make the real destination harder to spot.")
        if name == "qty_questionmark_url" and value >= 2:
            return _sig("Several question marks",
                        f"The link has {value} question marks. Stacked query strings are often used to bury the real destination.")
        if name == "qty_equal_url" and value >= 3:
            return _sig("Lots of parameter values",
                        f"The link has {value} '=' signs, typical of long tracking or redirect links.")
        if name == "qty_at_url" and value > 0:
            return _sig("An '@' symbol hides the real website",
                        f"Browsers ignore everything before '@' when finding the website. The real site here is {host}.")
        if name == "qty_and_url" and value >= 2:
            return _sig("Many extra parameters",
                        f"The link carries {value} '&' separators, adding clutter that can hide where it leads.")
        if name == "qty_exclamation_url" and value > 0:
            return _sig("Exclamation marks in the link",
                        "Exclamation marks are uncommon in ordinary web addresses and can be used to grab attention.")
        if name == "length_url" and value >= 75:
            return _sig("Unusually long link",
                        f"The link is {value} characters long. Long links can hide the real destination.")
        if name == "qty_tld_url" and value >= 3:
            return _sig("Stacked domain endings",
                        f"Common endings like .com or .net appear {value} times in the link, which can make it look more trustworthy than it is.")
        if name == "domain_length" and value >= 20:
            return _sig("A long website name",
                        f"The website name is {value} characters long. Long or padded names are common in look-alike domains.")
        if name == "domain_in_ip" and value == 1:
            return _sig("A number instead of a website name",
                        "The link sends you to a numeric IP address rather than a named website. That is unusual for public sites.")
        if name == "qty_params" and value >= 3:
            return _sig("Lots of extra data in the link",
                        f"The link has {value} query parameters. Extra parameters can hide where the link really leads.")
        if name == "email_in_url" and value == 1:
            return _sig("An email address inside the link",
                        "Including an email address in a link is a common way to make a phishing page look personal or official.")
        if name == "url_shortened" and value == 1:
            return _sig("Shortened link hides the destination",
                        "This uses a link-shortening service, so the address you see is not the site you will end up on.")
        return None

    # Reassuring signals shown for Safe results.
    if name == "domain_length" and 0 < value <= 20:
        return _sig("Short, simple website name",
                    f"The website name is only {value} characters long, leaving less room to imitate a real brand.")
    if name == "length_url" and 0 < value <= 60:
        return _sig("A reasonably short link",
                    f"At {value} characters, the link is not unusually long.")
    if name == "qty_tld_url" and value <= 2:
        return _sig("No stacked domain endings",
                    "The link does not repeat common endings like .com or .net to look trustworthy.")
    if name == "qty_dot_url" and 0 < value <= 2:
        return _sig("A simple address",
                    f"The link has only {value} dot(s), so there are no extra domain-like parts to mislead you.")
    if name == "qty_hyphen_url" and value <= 1:
        return _sig("Few or no hyphens",
                    "The link does not use many hyphens, which are common in look-alike domains.")
    if name == "qty_at_url" and value == 0:
        return _sig("No '@' trick",
                    "The link does not use an '@' symbol to hide the real website.")
    if name == "qty_underline_url" and value == 0:
        return _sig("No underscores",
                    "The link avoids unusual underscore punctuation.")
    if name == "qty_equal_url" and value <= 1:
        return _sig("Few parameter values",
                    "The link does not carry a long list of '=' parameters.")
    if name == "qty_and_url" and value <= 1:
        return _sig("Few extra parameters",
                    "The link does not chain many parameters together.")
    if name == "qty_questionmark_url" and value <= 1:
        return _sig("No stacked query strings",
                    "The link does not use multiple question marks to bury extra data.")
    if name == "qty_slash_url" and value <= 4:
        return _sig("A straightforward path",
                    f"The link uses {value} slashes, which is typical of an ordinary web address.")
    if name == "domain_in_ip" and value == 0:
        return _sig("Uses a named website",
                    "The link goes to a named domain instead of a raw numeric address.")
    if name == "qty_params" and value == 0:
        return _sig("No query parameters",
                    "The link does not carry extra parameter data after a question mark.")
    if name == "email_in_url" and value == 0:
        return _sig("No email address embedded",
                    "No email address is used inside the link to make it look official.")
    if name == "url_shortened" and value == 0:
        return _sig("Not a known link shortener",
                    "The address does not come from a common link-shortening service.")
    return None


def _sig(title: str, detail: str) -> dict:
    return {"title": title, "detail": detail}


def _collect_signals(raw: dict, verdict_key: str) -> list[dict]:
    host = (raw.get("ioc") or {}).get("target_host") or (raw.get("anatomy") or {}).get("netloc") or "the website"
    top = list(raw.get("top_features") or [])
    signals: list[dict] = []
    seen: set[str] = set()

    def add_from(feature: dict, positive: bool) -> None:
        text = _signal_text(feature, host, positive)
        if text and text["title"] not in seen:
            seen.add(text["title"])
            signals.append(text)

    if verdict_key == "safe":
        for feature in top:
            if float(feature.get("shap_value", 0)) < 0:
                add_from(feature, False)
                if len(signals) >= 3:
                    break
        if not signals:
            for feature in raw.get("all_features") or []:
                if float(feature.get("shap_value", 0)) < 0:
                    add_from(feature, False)
                    if len(signals) >= 2:
                        break
        if not signals:
            signals.append(_sig("Overall structure looks ordinary",
                                "The link's length, website name, and punctuation are similar to typical safe links."))
    elif verdict_key in ("dangerous", "suspicious"):
        for feature in top:
            if float(feature.get("shap_value", 0)) > 0:
                add_from(feature, True)
                if len(signals) >= 4:
                    break
        if not signals:
            brand = _brand_from_analysis(raw) if raw.get("rule_override") == "BRAND IMPERSONATION RULE" else None
            if verdict_key == "dangerous" and brand:
                signals.append(_sig(f"A name that imitates {brand}",
                                    f"The website name was built to look like {brand}, but it is not hosted on {brand}'s official domain."))
            elif verdict_key == "dangerous":
                signals.append(_sig("Looks like a phishing link",
                                    "The link's overall structure is similar to patterns seen in known phishing links."))
            else:
                signals.append(_sig("An unusual structure",
                                    "The link has a structure the model does not often see in ordinary safe links."))
    return signals


def risk_level(score) -> dict:
    if score is None:
        return {"key": "unknown", "label": "Not rated"}
    score = float(score)
    if score < 25:
        return {"key": "low", "label": "Low"}
    if score < 50:
        return {"key": "moderate", "label": "Moderate"}
    if score < 75:
        return {"key": "high", "label": "High"}
    return {"key": "critical", "label": "Critical"}


def _verdict_copy(raw: dict, base: dict) -> dict:
    key = base["key"]
    rule = raw.get("rule_override")
    root = (raw.get("ioc") or {}).get("root_domain") or (raw.get("anatomy") or {}).get("root_domain") or "this site"
    summary = base["summary"]

    if key == "safe" and rule == "AUTHORITY ALLOWLIST RULE":
        summary = f"{root} is a well-known domain with no redirect trick detected. No strong warning signs were found."
    elif key == "dangerous" and rule == "BRAND IMPERSONATION RULE":
        brand = _brand_from_analysis(raw)
        summary = f"This link appears to impersonate {brand or 'a well-known brand'} using a different website."
    elif key == "dangerous":
        summary = "The link has several qualities commonly found in phishing links."
    elif key == "suspicious" and rule == "URL SHORTENER RULE":
        summary = "The real destination is still hidden behind a shortened link."
    elif key == "suspicious" and rule == "USER-HOSTED CONTENT RULE":
        summary = "This page sits on a platform where anyone can publish, so the domain cannot vouch for it."
    elif key == "suspicious" and rule in ("PUBLIC IP RULE", "OBFUSCATED IP RULE"):
        summary = "The link uses a numeric address instead of a named website, which is unusual."
    elif key == "unknown" and rule == "PRIVATE IP RULE":
        summary = "This is a private or local network address, not a public website."
    elif key == "safe" and rule is None:
        summary = "Nothing in the link's structure strongly resembles a known phishing pattern."

    return {
        "key": key,
        "label": base["label"],
        "summary": summary,
    }


def _confidence(score, verdict_key: str) -> dict | None:
    if score is None or verdict_key == "unknown":
        return None
    score = max(0.0, min(100.0, float(score)))
    # Certainty in the verdict shown: distance from the 50/50 midpoint, on a
    # 50-100 scale. Safe calls with low threat scores and Dangerous calls with
    # high threat scores both produce high values. Cap just below 100 so the
    # interface never claims absolute certainty.
    value = round(min(99.9, max(score, 100.0 - score)), 1)
    return {"score": value, "unit": "percent"}


def _present(raw: dict, url: str) -> dict:
    """Present one raw analysis result without merging any redirect context."""
    level = raw.get("level") or "suspicious"
    base = LEVEL_COPY.get(level, LEVEL_COPY["suspicious"])
    verdict = _verdict_copy(raw, base)
    key = verdict["key"]

    score = raw.get("risk_score")
    score = None if score is None else round(float(score), 1)
    raw_ml_score = raw.get("raw_ml_score")
    raw_ml_score = None if raw_ml_score is None else round(float(raw_ml_score), 1)

    signals = _collect_signals(raw, key) if key != "unknown" else []
    if key == "unknown":
        signals = [_sig("Local network address",
                        "The link points to a private or local address, so it was not assessed as a public website.")]

    return {
        "url": url,
        "defanged_url": defang_url(url),
        "verdict": verdict,
        "confidence": _confidence(score, key),
        "risk": {
            "score": score,
            "level": risk_level(score),
            "raw_ml_score": raw_ml_score,
        },
        "why": {
            "rule": _rule_copy(raw),
            "signals": signals,
        },
        "advice": RULE_ADVICE.get(raw.get("rule_override"), ADVICE.get(key, ADVICE["suspicious"])),
    }


def _default_destination() -> dict:
    return {
        "attempted": False,
        "status": "not_needed",
        "final_url": None,
        "final_defanged_url": None,
        "hops": [],
        "message": None,
    }


def build_public_result(
    raw_original: dict,
    normalized_original: str,
    destination: dict | None = None,
    destination_analysis: dict | None = None,
) -> dict:
    """Build the stable public payload used by the UI and ``POST /api/check``.

    The verdict for the entered link always comes from the existing classifier.
    Safe redirect expansion can only add caution: if the destination is
    Suspicious or Dangerous, the destination analysis becomes the main result.
    A safe destination never downgrades a cautious original result, so the
    original rule layer's decision is preserved.
    """
    destination_info = dict(_default_destination())
    if destination:
        destination_info.update(destination)

    expanded_to = None
    if (
        destination_info.get("status") == "expanded"
        and destination_info.get("final_url")
        and destination_analysis is not None
        and destination_info["final_url"] != normalized_original
    ):
        expanded_to = destination_info["final_url"]

    destination_core = None
    if expanded_to:
        destination_core = _present(destination_analysis, expanded_to)

    primary_raw = raw_original
    checked_url = normalized_original
    original_analysis = None
    if destination_core is not None:
        original_level = raw_original.get("level")
        destination_level = destination_analysis.get("level")
        # Caution escalates, never downgrades: a safe final page does not erase
        # the original shortener/redirect rule, while a suspicious or dangerous
        # final page takes over the main verdict and explanation.
        if destination_level == "malicious" or (
            destination_level == "suspicious" and original_level != "malicious"
        ):
            primary_raw = destination_analysis
            checked_url = expanded_to
            original_analysis = raw_original

    core = _present(primary_raw, checked_url)

    destination_out = dict(destination_info)
    if destination_core is not None:
        destination_out["final_defanged_url"] = destination_core["defanged_url"]
        destination_out["assessment"] = {
            "defanged_url": destination_core["defanged_url"],
            "verdict": destination_core["verdict"],
            "confidence": destination_core["confidence"],
            "risk": destination_core["risk"],
            "why": destination_core["why"],
            "advice": destination_core["advice"],
        }
        destination_out["is_primary"] = checked_url == expanded_to
    else:
        destination_out["assessment"] = None
        destination_out["is_primary"] = False

    return {
        "input_url": normalized_original,
        "checked_url": checked_url,
        "defanged_url": core["defanged_url"],
        "original_defanged_url": defang_url(normalized_original),
        "was_expanded": bool(destination_core is not None),
        "verdict": core["verdict"],
        "confidence": core["confidence"],
        "risk": core["risk"],
        "why": core["why"],
        "advice": core["advice"],
        "destination": destination_out,
        "analysis": primary_raw,
        "original_analysis": original_analysis,
    }
