"""Shared URL validation, lexical feature extraction, and threat-indicator analysis.

All analysis is strictly static and offline: URLs are parsed as text and never
fetched, resolved via DNS, or opened.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlsplit

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

MAX_URL_LENGTH = 2000

ALLOWED_SCHEMES = {"http", "https"}
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file", "about", "blob"}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov",
    "work", "support", "country", "stream", "download", "loan", "win",
    "bid", "icu", "buzz", "rest", "surf", "cam", "cfd", "sbs", "cyou", "pw",
}

ABUSED_HOSTING_SUFFIXES = {
    "workers.dev", "pages.dev", "netlify.app", "vercel.app", "web.app",
    "firebaseapp.com", "herokuapp.com", "ngrok-free.app", "ngrok.io",
    "trycloudflare.com", "duckdns.org", "no-ip.com", "blogspot.com",
    "weebly.com", "wixsite.com", "000webhostapp.com", "glitch.me",
    "replit.dev", "onrender.com", "railway.app",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at",
}

# Common 2-label public suffixes so brand checks extract the registrable domain accurately.
MULTI_PART_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au", "gov.au",
    "co.in", "org.in", "gov.in", "ac.in",
    "co.jp", "ne.jp", "or.jp",
    "com.br", "com.sg", "com.hk", "co.nz",
}

OFFICIAL_BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "microsoft": {
        "microsoft.com", "live.com", "office.com",
        "microsoftonline.com", "azure.com", "outlook.com",
    },
    "office365": {"office.com", "microsoft.com", "microsoftonline.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com"},
    "google": {"google.com", "googleapis.com", "googleusercontent.com", "youtube.com"},
    "gmail": {"google.com", "gmail.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citi.com", "citibank.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "linkedin": {"linkedin.com"},
    "adobe": {"adobe.com"},
    "dropbox": {"dropbox.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "steamcommunity": {"steamcommunity.com", "steampowered.com"},
    "steampowered": {"steampowered.com", "steamcommunity.com"},
    "github": {"github.com", "githubusercontent.com"},
}

LURE_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "security", "update", "confirm", "account", "banking", "wallet",
    "recover", "suspend", "suspended", "urgent", "expire", "unlock",
    "password", "credential", "webscr", "auth", "sso", "validate",
    "invoice", "refund", "kyc", "seed", "billing", "tradeoffer",
}

FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_digits",
    "digit_ratio",
    "num_params",
    "num_subdomains",
    "has_at_symbol",
    "has_ip_host",
    "has_punycode",
    "is_https",
    "has_nonstandard_port",
    "has_double_slash_redirect",
    "has_suspicious_tld",
    "is_abused_hosting",
    "is_shortener",
    "lure_keyword_count",
    "brand_impersonation",
    "brand_typosquat",
    "host_entropy",
    "path_entropy",
    "percent_encoded_count",
]

_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_PERCENT_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
_EMAIL_URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)

_LEET_TRANS = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "$": "s",
    "@": "a",
})


def sanitize_for_log(value: str, max_len: int = 200) -> str:
    """Strip control characters and truncate a string before writing to logs."""
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in value)
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "...[truncated]"
    return cleaned


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_host(host: str) -> bool:
    """Return True if host is an IPv4 or IPv6 address literal."""
    if not host:
        return False
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def _extract_registrable_domain(host: str) -> str:
    """Approximate the registrable domain (eTLD+1) offline."""
    if not host or _is_ip_host(host):
        return host
    labels = [part for part in host.lower().strip(".").split(".") if part]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(token: str) -> list[str]:
    """Return candidate de-obfuscated variants (leetspeak + rn->m, vv->w)."""
    base = token.lower()
    variants = {base, base.translate(_LEET_TRANS)}
    # '1' commonly stands for either 'l' or 'i' in typosquats (e.g. paypa1 vs steamcommun1ty)
    variants.add(base.replace("0", "o").replace("1", "i").replace("3", "e").replace("4", "a").replace("5", "s"))
    expanded = set()
    for v in variants:
        expanded.add(v)
        expanded.add(v.replace("rn", "m").replace("vv", "w"))
    return list(expanded)


def _detect_brand_typosquat(host: str, registrable_domain: str) -> list[str]:
    """Detect leetspeak or single-character typosquatted brands in domain labels."""
    if not host or _is_ip_host(host):
        return []
    labels = [lbl for lbl in host.lower().split(".") if lbl]
    # Inspect domain labels excluding the final TLD
    candidate_tokens: set[str] = set()
    for lbl in labels[:-1]:
        candidate_tokens.add(lbl)
        for sub in lbl.split("-"):
            if len(sub) >= 4:
                candidate_tokens.add(sub)

    flagged: list[str] = []
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if registrable_domain in official_domains:
            continue
        if len(brand) < 5:
            continue
        for token in candidate_tokens:
            if abs(len(token) - len(brand)) > 2:
                continue
            for norm_tok in _normalize_homoglyphs(token):
                # Skip exact match since _detect_brand_impersonation handles it
                if norm_tok == brand and token == brand:
                    continue
                if norm_tok == brand:
                    flagged.append(brand)
                    break
                max_dist = 1 if len(brand) <= 8 else 2
                if _levenshtein(norm_tok, brand) <= max_dist:
                    flagged.append(brand)
                    break
            if brand in flagged:
                break
    return sorted(set(flagged))


def _is_abused_hosting(host: str) -> bool:
    """Return True if host sits under a commonly abused serverless/free-hosting suffix."""
    lowered = host.lower().strip(".")
    return any(lowered == suf or lowered.endswith(f".{suf}") for suf in ABUSED_HOSTING_SUFFIXES)


def validate_and_normalize_url(raw_url: Any) -> tuple[str | None, Any, str | None]:
    """Validate an untrusted URL string and return (normalized_url, split_result, error).

    Bare host/path inputs (without a scheme) are normalized with ``http://`` for
    consistent lexical parsing while preserving explicit scheme detection elsewhere.
    """
    if not isinstance(raw_url, str):
        return None, None, "URL must be a string."

    cleaned = raw_url.strip()
    if not cleaned:
        return None, None, "URL cannot be empty."

    if len(cleaned) > MAX_URL_LENGTH:
        return None, None, f"URL exceeds maximum length of {MAX_URL_LENGTH} characters."

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None, None, "URL contains invalid control characters."

    if any(ch.isspace() for ch in cleaned):
        return None, None, "URL cannot contain whitespace."

    scheme_match = _SCHEME_RE.match(cleaned)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme in DANGEROUS_SCHEMES:
            return None, None, f"Unsupported or unsafe URL scheme '{scheme}:'."
        if scheme not in ALLOWED_SCHEMES:
            return None, None, f"Only http:// and https:// URLs are supported (got '{scheme}:')."
        if not cleaned.lower().startswith(f"{scheme}://"):
            return None, None, "Malformed URL: missing '//' after scheme."
        normalized = cleaned
    else:
        normalized = f"http://{cleaned}"

    try:
        parsed = urlsplit(normalized)
        host = parsed.hostname
        _ = parsed.port  # Validates port range (0..65535) if present.
    except ValueError:
        return None, None, "Malformed URL syntax or invalid port."

    if not host:
        return None, None, "URL must include a valid host or domain name."

    if not _is_ip_host(host) and "." not in host and host != "localhost":
        return None, None, "Host must be a valid domain name or IP address."

    return normalized, parsed, None


def extract_urls_from_text(text: str, max_urls: int = 100) -> list[str]:
    """Extract deduplicated http(s)/www URLs from raw email or message text."""
    if not isinstance(text, str) or not text.strip():
        return []
    seen: set[str] = set()
    extracted: list[str] = []
    for match in _EMAIL_URL_RE.findall(text):
        cleaned = match.rstrip(".,;:!?\"'<>)]}")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            extracted.append(cleaned)
            if len(extracted) >= max_urls:
                break
    return extracted


def _detect_brand_impersonation(host: str, registrable_domain: str, path_and_query: str) -> list[str]:
    """Detect brand names appearing in host/path when the registrable domain is not official."""
    impersonated: list[str] = []
    combined = f"{host} {path_and_query}".lower()
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if brand in combined and registrable_domain not in official_domains:
            impersonated.append(brand)
    return sorted(set(impersonated))


def _find_lure_keywords(host: str, path_and_query: str) -> list[str]:
    """Return sorted lure keywords found in the URL."""
    tokens = set(re.split(r"[^a-z0-9-]+", f"{host} {path_and_query}".lower()))
    joined = f"{host} {path_and_query}".lower()
    found = {kw for kw in LURE_KEYWORDS if kw in tokens or kw in joined}
    return sorted(found)


def extract_lexical_features(raw_url: str) -> dict[str, float]:
    """Extract numeric lexical cybersecurity features from a URL string."""
    normalized, parsed, err = validate_and_normalize_url(raw_url)
    if err or parsed is None or normalized is None:
        return {name: 0.0 for name in FEATURE_NAMES}

    raw_lower = raw_url.strip().lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    path_and_query = f"{path}?{query}" if query else path
    registrable_domain = _extract_registrable_domain(host)

    is_ip = _is_ip_host(host)
    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if labels and not is_ip else ""

    if is_ip:
        num_subdomains = 0
    else:
        reg_labels = len(registrable_domain.split(".")) if registrable_domain else 0
        num_subdomains = max(0, len(labels) - reg_labels)

    num_digits = sum(ch.isdigit() for ch in normalized)
    port = parsed.port
    has_nonstandard_port = bool(port is not None and port not in (80, 443))

    lures = _find_lure_keywords(host, path_and_query)
    brands = _detect_brand_impersonation(host, registrable_domain, path_and_query)
    typosquats = _detect_brand_typosquat(host, registrable_domain)

    return {
        "url_length": float(len(normalized)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots": float(normalized.count(".")),
        "num_hyphens": float(normalized.count("-")),
        "num_underscores": float(normalized.count("_")),
        "num_slashes": float(path.count("/")),
        "num_digits": float(num_digits),
        "digit_ratio": float(num_digits / max(len(normalized), 1)),
        "num_params": float(len(query.split("&")) if query else 0),
        "num_subdomains": float(num_subdomains),
        "has_at_symbol": float("@" in parsed.netloc),
        "has_ip_host": float(is_ip),
        "has_punycode": float("xn--" in host),
        "is_https": float(raw_lower.startswith("https://")),
        "has_nonstandard_port": float(has_nonstandard_port),
        "has_double_slash_redirect": float("//" in path or "//" in query),
        "has_suspicious_tld": float(tld in SUSPICIOUS_TLDS),
        "is_abused_hosting": float(_is_abused_hosting(host)),
        "is_shortener": float(registrable_domain in URL_SHORTENERS),
        "lure_keyword_count": float(len(lures)),
        "brand_impersonation": float(len(brands) > 0),
        "brand_typosquat": float(len(typosquats) > 0),
        "host_entropy": float(_shannon_entropy(host)),
        "path_entropy": float(_shannon_entropy(path)),
        "percent_encoded_count": float(len(_PERCENT_ENC_RE.findall(normalized))),
    }


class UrlLexicalTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer converting URL strings into lexical feature arrays."""

    def fit(self, X: Any, y: Any = None) -> "UrlLexicalTransformer":
        return self

    def transform(self, X: Any) -> np.ndarray:
        rows = []
        for item in X:
            feats = extract_lexical_features(str(item) if item is not None else "")
            rows.append([feats[name] for name in FEATURE_NAMES])
        if not rows:
            return np.empty((0, len(FEATURE_NAMES)), dtype=np.float64)
        return np.asarray(rows, dtype=np.float64)


def analyze_url_indicators(raw_url: str) -> dict[str, Any]:
    """Return structured parsed metadata, lexical metrics, and threat indicators."""
    normalized, parsed, err = validate_and_normalize_url(raw_url)
    if err or parsed is None or normalized is None:
        return {"parsed": {}, "indicators": [], "lexical": {}}

    raw_lower = raw_url.strip().lower()
    explicit_https = raw_lower.startswith("https://")
    explicit_http = raw_lower.startswith("http://")
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    query = parsed.query or ""
    path_and_query = f"{path}?{query}" if query else path
    registrable_domain = _extract_registrable_domain(host)
    is_ip = _is_ip_host(host)
    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if labels and not is_ip else ""
    reg_labels = len(registrable_domain.split(".")) if registrable_domain and not is_ip else 0
    num_subdomains = 0 if is_ip else max(0, len(labels) - reg_labels)

    indicators: list[dict[str, str]] = []

    if "@" in parsed.netloc:
        indicators.append({
            "id": "userinfo_at_symbol",
            "severity": "high",
            "title": "Embedded '@' userinfo obfuscation",
            "detail": "Text before '@' in the authority section can disguise the real destination host.",
        })

    if is_ip:
        indicators.append({
            "id": "ip_literal_host",
            "severity": "high",
            "title": "Direct IP address host",
            "detail": f"URL points directly to IP address '{host}' instead of a domain name.",
        })

    if "xn--" in host:
        indicators.append({
            "id": "punycode_idn",
            "severity": "high",
            "title": "Punycode / IDN homograph prefix (xn--)",
            "detail": "Internationalized domain encoding can mimic legitimate brand characters.",
        })

    brands = _detect_brand_impersonation(host, registrable_domain, path_and_query)
    if brands:
        indicators.append({
            "id": "brand_impersonation",
            "severity": "high",
            "title": f"Potential brand impersonation ({', '.join(brands)})",
            "detail": (
                f"Brand term appears in the URL while registrable domain is '{registrable_domain}'."
            ),
        })

    typosquats = _detect_brand_typosquat(host, registrable_domain)
    if typosquats:
        indicators.append({
            "id": "brand_typosquat",
            "severity": "high",
            "title": f"Possible typosquatted brand domain ({', '.join(typosquats)})",
            "detail": (
                f"Domain '{host}' closely resembles a protected brand using character substitution or lookalike spelling."
            ),
        })

    if _is_abused_hosting(host):
        indicators.append({
            "id": "abused_hosting_platform",
            "severity": "medium",
            "title": f"Shared serverless/free-hosting domain ({registrable_domain})",
            "detail": "Phishing kits frequently host credential pages on shared developer or free hosting subdomains.",
        })

    if tld in SUSPICIOUS_TLDS:
        indicators.append({
            "id": "suspicious_tld",
            "severity": "medium",
            "title": f"High-abuse top-level domain (.{tld})",
            "detail": f"The '.{tld}' TLD is frequently observed in disposable phishing campaigns.",
        })

    if num_subdomains >= 3:
        indicators.append({
            "id": "excessive_subdomains",
            "severity": "medium",
            "title": f"Deep subdomain nesting ({num_subdomains} subdomains)",
            "detail": "Attackers often stack legitimate-looking words as subdomains before their domain.",
        })

    if registrable_domain in URL_SHORTENERS:
        indicators.append({
            "id": "url_shortener",
            "severity": "medium",
            "title": f"URL shortener domain ({registrable_domain})",
            "detail": "Shortened links obscure the final destination host.",
        })

    lures = _find_lure_keywords(host, path_and_query)
    if len(lures) >= 2:
        indicators.append({
            "id": "lure_keywords",
            "severity": "medium",
            "title": f"Multiple credential/urgency keywords ({', '.join(lures[:5])})",
            "detail": "Combination of account, login, or urgency terms commonly used in phishing lures.",
        })
    elif len(lures) == 1:
        indicators.append({
            "id": "lure_keyword_single",
            "severity": "low",
            "title": f"Account/action keyword present ({lures[0]})",
            "detail": "Common in both legitimate login portals and credential-harvesting pages.",
        })

    if parsed.port is not None and parsed.port not in (80, 443):
        indicators.append({
            "id": "nonstandard_port",
            "severity": "medium",
            "title": f"Non-standard port (:{parsed.port})",
            "detail": "Legitimate public web services rarely serve end-user pages on custom ports.",
        })

    if "//" in parsed.path or "//" in query:
        indicators.append({
            "id": "double_slash_redirect",
            "severity": "low",
            "title": "Secondary '//' sequence in path or query",
            "detail": "May indicate an open-redirect parameter or path obfuscation.",
        })

    if len(normalized) > 90:
        indicators.append({
            "id": "long_url",
            "severity": "low",
            "title": f"Unusually long URL ({len(normalized)} characters)",
            "detail": "Long URLs are often used to hide suspicious domains or carry tracking payloads.",
        })

    if explicit_http:
        indicators.append({
            "id": "insecure_http",
            "severity": "low",
            "title": "Unencrypted HTTP scheme",
            "detail": "Uses plain http:// rather than https://.",
        })
    elif not explicit_https:
        indicators.append({
            "id": "missing_scheme",
            "severity": "info",
            "title": "No scheme specified",
            "detail": "Parsed as http:// for lexical analysis because no scheme was provided.",
        })
    else:
        indicators.append({
            "id": "https_scheme",
            "severity": "info",
            "title": "HTTPS scheme present",
            "detail": "Uses https:// (phishing sites also commonly obtain free TLS certificates).",
        })

    lexical = extract_lexical_features(raw_url)
    detected_brands = sorted(set(brands + typosquats))
    return {
        "parsed": {
            "scheme": "https" if explicit_https else ("http" if explicit_http else "unspecified"),
            "host": host,
            "registrable_domain": registrable_domain,
            "port": parsed.port,
            "path": path,
            "query_length": len(query),
            "brand": ", ".join(detected_brands),
        },
        "indicators": indicators,
        "lexical": {
            "url_length": int(lexical["url_length"]),
            "num_subdomains": int(lexical["num_subdomains"]),
            "host_entropy": round(lexical["host_entropy"], 2),
            "digit_ratio": round(lexical["digit_ratio"], 3),
            "lure_keyword_count": int(lexical["lure_keyword_count"]),
        },
    }
