"""Typosquatting domain generator and optional passive DNS metadata resolver."""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_HOMOGLYPH_SWAPS: dict[str, list[str]] = {
    "o": ["0", "u"],
    "0": ["o"],
    "l": ["1", "i"],
    "i": ["1", "l"],
    "1": ["l", "i"],
    "e": ["3", "a"],
    "a": ["4", "e", "u"],
    "s": ["5", "z"],
    "m": ["rn", "n"],
    "w": ["vv"],
    "g": ["q"],
    "u": ["v", "a"],
}

_ALT_TLDS = ["xyz", "top", "click", "icu", "net", "org", "co", "info"]


def normalize_target_domain(raw_input: str) -> tuple[str | None, str | None]:
    """Validate and extract a clean domain name (e.g. 'amazon.com') from user input."""
    if not isinstance(raw_input, str):
        return None, "Domain must be a string."
    cleaned = raw_input.strip().lower()
    if not cleaned:
        return None, "Please enter a domain name (e.g. amazon.com)."
    if len(cleaned) > 253 or any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        return None, "Invalid domain name."

    if "://" in cleaned:
        cleaned = urlsplit(cleaned).hostname or ""
    else:
        cleaned = cleaned.split("/")[0].split(":")[0]

    if cleaned.startswith("www.") and cleaned.count(".") >= 2:
        cleaned = cleaned[4:]

    cleaned = cleaned.strip(".")
    try:
        ipaddress.ip_address(cleaned)
        return None, "Enter a domain name, not an IP address."
    except ValueError:
        pass

    labels = cleaned.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        return None, "Enter a valid domain name such as example.com."

    return cleaned, None


def generate_typosquats(domain: str, max_results: int = 30) -> list[dict[str, str]]:
    """Generate categorized typosquat permutations for a target domain."""
    parts = domain.split(".")
    sld = parts[0]
    suffix = ".".join(parts[1:])

    seen: set[str] = {domain}
    variants: list[dict[str, str]] = []

    def _add(candidate_host: str, construction: str) -> None:
        if len(variants) >= max_results:
            return
        if candidate_host in seen:
            return
        labels = candidate_host.split(".")
        if any(not _DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
            return
        seen.add(candidate_host)
        variants.append({"domain": candidate_host, "construction": construction})

    # 1. Letter replacement (homoglyphs / lookalike swaps)
    for idx, ch in enumerate(sld):
        for repl in _HOMOGLYPH_SWAPS.get(ch, []):
            _add(f"{sld[:idx]}{repl}{sld[idx + 1:]}.{suffix}", "Letter replacement")

    # 2. Letter addition (repeated character or doubled end)
    for idx, ch in enumerate(sld):
        _add(f"{sld[:idx]}{ch}{sld[idx:]}.{suffix}", "Letter addition")
    if len(sld) >= 3:
        _add(f"{sld}{sld[-1]}.{suffix}", "Letter addition")

    # 3. Letter omission
    if len(sld) >= 4:
        for idx in range(len(sld)):
            _add(f"{sld[:idx]}{sld[idx + 1:]}.{suffix}", "Letter omission")

    # 4. Adjacent character transposition
    for idx in range(len(sld) - 1):
        if sld[idx] != sld[idx + 1]:
            swapped = f"{sld[:idx]}{sld[idx + 1]}{sld[idx]}{sld[idx + 2:]}"
            _add(f"{swapped}.{suffix}", "Transposition")

    # 5. Hyphenation / combo-squat
    if len(sld) >= 5 and "-" not in sld:
        mid = len(sld) // 2
        _add(f"{sld[:mid]}-{sld[mid:]}.{suffix}", "Hyphenation")
    for lure in ("login", "secure", "verify", "support"):
        _add(f"{sld}-{lure}.{suffix}", "Combo-squat")

    # 6. Alternative TLDs
    for tld in _ALT_TLDS:
        if tld != suffix:
            _add(f"{sld}.{tld}", "New TLD")

    return variants[:max_results]


def resolve_dns_metadata(domain: str, timeout: float = 1.5) -> dict[str, Any]:
    """Resolve A, NS, and MX records for a domain without making HTTP connections."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = timeout
    resolver.lifetime = timeout

    ip_address = "-"
    name_server = "-"
    has_mx = False

    try:
        answers = resolver.resolve(domain, "A")
        for rdata in answers:
            ip_address = str(rdata)
            break
    except (dns.exception.DNSException, OSError):
        pass

    try:
        ns_answers = resolver.resolve(domain, "NS")
        for rdata in ns_answers:
            name_server = str(rdata).rstrip(".")
            break
    except (dns.exception.DNSException, OSError):
        pass

    try:
        mx_answers = resolver.resolve(domain, "MX")
        has_mx = len(mx_answers) > 0
    except (dns.exception.DNSException, OSError):
        has_mx = False

    return {
        "ip_address": ip_address,
        "name_server": name_server,
        "mx_records": has_mx,
    }


def resolve_dns_batch(domains: list[str], timeout: float = 1.5) -> dict[str, dict[str, Any]]:
    """Resolve DNS metadata concurrently for a list of domains."""
    if not domains:
        return {}
    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(10, len(domains))) as pool:
        futures = {dom: pool.submit(resolve_dns_metadata, dom, timeout) for dom in domains}
        for dom, fut in futures.items():
            try:
                results[dom] = fut.result(timeout=timeout + 1.0)
            except Exception:
                results[dom] = {"ip_address": "-", "name_server": "-", "mx_records": False}
    return results
