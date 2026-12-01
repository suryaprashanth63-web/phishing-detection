"""Live passive domain intelligence (DNS, TLS certificate, WHOIS age, hosting inference).

Includes strict SSRF protection: private, loopback, link-local, and reserved IPs
are never queried for TLS or external metadata.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import dns.exception
import dns.resolver
import whois

_NS_HOSTING_PROVIDERS = {
    "cloudflare": "Cloudflare",
    "awsdns": "Amazon Route 53 / AWS",
    "azure-dns": "Microsoft Azure",
    "googledomains": "Google Cloud DNS",
    "google": "Google Cloud",
    "digitalocean": "DigitalOcean",
    "netlify": "Netlify",
    "vercel": "Vercel",
    "domaincontrol": "GoDaddy",
    "registrar-servers": "Namecheap",
    "namecheap": "Namecheap",
    "hostinger": "Hostinger",
    "hetzner": "Hetzner",
    "linode": "Akamai / Linode",
    "ovh": "OVHcloud",
    "bluehost": "Bluehost",
}

_HOST_SUFFIX_PROVIDERS = {
    "workers.dev": "Cloudflare Workers",
    "pages.dev": "Cloudflare Pages",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel",
    "web.app": "Firebase Hosting",
    "firebaseapp.com": "Firebase Hosting",
    "herokuapp.com": "Heroku",
    "github.io": "GitHub Pages",
    "onrender.com": "Render",
    "railway.app": "Railway",
    "ngrok-free.app": "ngrok Tunnel",
    "trycloudflare.com": "Cloudflare Tunnel",
}


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def infer_hosting_provider(host: str, name_server: str = "-", ptr_host: str = "") -> str:
    """Infer hosting/CDN provider from host suffix, NS, or PTR hostname."""
    host_l = (host or "").lower()
    for suffix, provider in _HOST_SUFFIX_PROVIDERS.items():
        if host_l == suffix or host_l.endswith("." + suffix):
            return provider

    combined = f"{name_server} {ptr_host}".lower()
    for needle, provider in _NS_HOSTING_PROVIDERS.items():
        if needle in combined:
            return provider
    return "Unknown"


def _resolve_dns(host: str, timeout: float = 1.5) -> dict[str, Any]:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = timeout
    resolver.lifetime = timeout

    ip_address = "-"
    name_server = "-"
    has_mx = False
    ptr_host = ""

    # If host is already an IP literal, validate it without DNS A lookup
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        ip_address = str(ip_obj)
    except ValueError:
        try:
            a_ans = resolver.resolve(host, "A")
            for r in a_ans:
                ip_address = str(r)
                break
        except (dns.exception.DNSException, OSError):
            pass

        try:
            ns_ans = resolver.resolve(host, "NS")
            for r in ns_ans:
                name_server = str(r).rstrip(".")
                break
        except (dns.exception.DNSException, OSError):
            pass

        try:
            mx_ans = resolver.resolve(host, "MX")
            has_mx = len(mx_ans) > 0
        except (dns.exception.DNSException, OSError):
            has_mx = False

    if ip_address != "-" and is_public_ip(ip_address):
        try:
            socket.setdefaulttimeout(timeout)
            ptr_host = socket.gethostbyaddr(ip_address)[0]
        except OSError:
            ptr_host = ""

    return {
        "ip_address": ip_address,
        "name_server": name_server,
        "mx_records": has_mx,
        "ptr_host": ptr_host,
        "hosting_provider": infer_hosting_provider(host, name_server, ptr_host),
    }


def _inspect_tls(host: str, ip_address: str, timeout: float = 1.8) -> dict[str, Any]:
    """Perform a passive TLS handshake (no HTTP request) to inspect cert issuer & validity."""
    if not host or ip_address == "-" or not is_public_ip(ip_address):
        return {"tls_valid": None, "tls_issuer": "-", "tls_expires": "-"}

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip_address, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
        if not cert:
            return {"tls_valid": False, "tls_issuer": "-", "tls_expires": "-"}
        issuer_tuples = cert.get("issuer", ())
        issuer_dict = dict(x[0] for x in issuer_tuples if x)
        issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown CA"
        not_after = str(cert.get("notAfter") or "-")
        return {"tls_valid": True, "tls_issuer": issuer, "tls_expires": not_after}
    except (ssl.SSLError, OSError, TimeoutError):
        return {"tls_valid": False, "tls_issuer": "-", "tls_expires": "-"}


def _lookup_whois(domain: str) -> dict[str, Any]:
    """Query WHOIS registrar and domain age in days (best-effort, non-blocking)."""
    if not domain:
        return {"registrar": "-", "domain_age_days": None}
    try:
        ipaddress.ip_address(domain.strip("[]"))
        return {"registrar": "-", "domain_age_days": None}
    except ValueError:
        pass

    try:
        data = whois.whois(domain)
        registrar = data.registrar
        if isinstance(registrar, list):
            registrar = registrar[0] if registrar else "-"
        creation = data.creation_date
        if isinstance(creation, list):
            creation = creation[0] if creation else None
        age_days = None
        if isinstance(creation, datetime):
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            age_days = max(0, (datetime.now(timezone.utc) - creation).days)
        return {
            "registrar": str(registrar) if registrar else "-",
            "domain_age_days": age_days,
        }
    except Exception:
        return {"registrar": "-", "domain_age_days": None}


def enrich_domain_live(
    host: str,
    registrable_domain: str,
    *,
    include_tls: bool = True,
    include_whois: bool = True,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Gather passive DNS, TLS certificate, and WHOIS metadata safely."""
    if not host:
        return {
            "ip_address": "-",
            "name_server": "-",
            "mx_records": False,
            "hosting_provider": "Unknown",
            "tls_valid": None,
            "tls_issuer": "-",
            "tls_expires": "-",
            "registrar": "-",
            "domain_age_days": None,
        }

    dns_info = _resolve_dns(host, timeout=min(timeout, 2.0))
    tls_info: dict[str, Any] = {"tls_valid": None, "tls_issuer": "-", "tls_expires": "-"}
    whois_info: dict[str, Any] = {"registrar": "-", "domain_age_days": None}

    with ThreadPoolExecutor(max_workers=2) as pool:
        tls_fut = (
            pool.submit(_inspect_tls, host, dns_info["ip_address"], min(timeout, 2.0))
            if include_tls
            else None
        )
        whois_fut = (
            pool.submit(_lookup_whois, registrable_domain or host)
            if include_whois
            else None
        )
        if tls_fut is not None:
            try:
                tls_info = tls_fut.result(timeout=timeout + 0.5)
            except Exception:
                pass
        if whois_fut is not None:
            try:
                whois_info = whois_fut.result(timeout=timeout + 1.5)
            except Exception:
                pass

    return {
        "ip_address": dns_info["ip_address"],
        "name_server": dns_info["name_server"],
        "mx_records": dns_info["mx_records"],
        "hosting_provider": dns_info["hosting_provider"],
        "tls_valid": tls_info["tls_valid"],
        "tls_issuer": tls_info["tls_issuer"],
        "tls_expires": tls_info["tls_expires"],
        "registrar": whois_info["registrar"],
        "domain_age_days": whois_info["domain_age_days"],
    }
