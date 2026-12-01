"""Safe offline .eml email parser for extracting headers, attachments, and URLs."""

from __future__ import annotations

import email
import re
from email import policy
from email.utils import parseaddr
from typing import Any

from bs4 import BeautifulSoup

from features import extract_urls_from_text

RISKY_ATTACHMENT_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".wsf", ".hta", ".iso", ".img", ".lnk", ".html", ".htm", ".svg",
    ".zip", ".rar", ".7z", ".docm", ".xlsm",
}

_URL_SCHEME_PREFIX = re.compile(r"^https?://", re.IGNORECASE)


def parse_eml_bytes(raw_bytes: bytes, max_urls: int = 100) -> dict[str, Any]:
    """Parse raw .eml bytes and extract metadata, security warnings, attachments, and URLs."""
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    subject = str(msg.get("Subject") or "(no subject)")
    from_raw = str(msg.get("From") or "")
    to_raw = str(msg.get("To") or "")
    reply_to_raw = str(msg.get("Reply-To") or "")
    return_path = str(msg.get("Return-Path") or "")
    auth_results = str(msg.get("Authentication-Results") or "")
    date_hdr = str(msg.get("Date") or "")

    _, from_addr = parseaddr(from_raw)
    _, reply_addr = parseaddr(reply_to_raw)
    from_domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    reply_domain = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""

    email_signals: list[dict[str, str]] = []
    if reply_domain and from_domain and reply_domain != from_domain:
        email_signals.append({
            "severity": "high",
            "title": "From / Reply-To domain mismatch",
            "detail": f"Sender domain '{from_domain}' differs from Reply-To domain '{reply_domain}'.",
        })

    auth_lower = auth_results.lower()
    if "spf=fail" in auth_lower or "spf=softfail" in auth_lower:
        email_signals.append({
            "severity": "high",
            "title": "SPF check failed in Authentication-Results",
            "detail": "Email headers report SPF validation failure.",
        })
    if "dkim=fail" in auth_lower:
        email_signals.append({
            "severity": "high",
            "title": "DKIM signature check failed",
            "detail": "Email headers report DKIM verification failure.",
        })
    if "dmarc=fail" in auth_lower:
        email_signals.append({
            "severity": "high",
            "title": "DMARC policy check failed",
            "detail": "Email headers report DMARC alignment/authentication failure.",
        })

    attachments: list[dict[str, Any]] = []
    text_chunks: list[str] = []
    seen_urls: set[str] = set()
    extracted_urls: list[str] = []

    def _add_url(candidate: str) -> None:
        cleaned = candidate.strip().rstrip(".,;:!?\"'<>)]}")
        if not cleaned or len(extracted_urls) >= max_urls:
            return
        if not _URL_SCHEME_PREFIX.match(cleaned) and not cleaned.lower().startswith("www."):
            return
        if cleaned not in seen_urls:
            seen_urls.add(cleaned)
            extracted_urls.append(cleaned)

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        content_disposition = str(part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if filename or content_disposition == "attachment":
            fname = str(filename or "unnamed_attachment")
            ext = ""
            if "." in fname:
                ext = "." + fname.rsplit(".", 1)[-1].lower()
            is_risky = ext in RISKY_ATTACHMENT_EXTENSIONS
            attachments.append({
                "filename": fname,
                "content_type": part.get_content_type(),
                "risky": is_risky,
            })
            if is_risky:
                email_signals.append({
                    "severity": "medium",
                    "title": f"Potentially risky attachment ({fname})",
                    "detail": f"Attachment extension '{ext}' is commonly used in phishing/malware delivery.",
                })
            continue

        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue

        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True)
            content = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else ""

        if not isinstance(content, str):
            continue

        if ctype == "text/html":
            soup = BeautifulSoup(content, "html.parser")
            for tag in soup.find_all("a", href=True):
                _add_url(str(tag["href"]))
            text_chunks.append(soup.get_text(" "))
        else:
            text_chunks.append(content)

    for url in extract_urls_from_text("\n".join(text_chunks), max_urls=max_urls):
        _add_url(url)

    return {
        "headers": {
            "subject": subject,
            "from": from_raw or "-",
            "to": to_raw or "-",
            "reply_to": reply_to_raw or "-",
            "return_path": return_path or "-",
            "date": date_hdr or "-",
        },
        "email_signals": email_signals,
        "attachments": attachments,
        "urls": extracted_urls,
    }
