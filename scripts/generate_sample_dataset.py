"""Generate a balanced synthetic starter dataset at data/phishing_urls.csv.

This lets the Phishing Link Checker train and run locally out of the box.
For production accuracy, replace data/phishing_urls.csv with a larger real-world
dataset (e.g., Kaggle Phishing URLs, PhishTank, OpenPhish + Tranco) and re-run train.py.
"""

from __future__ import annotations

import csv
import random
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
OUTPUT_PATH = ROOT_DIR / "data" / "phishing_urls.csv"


def _build_benign_urls(rng: random.Random, target: int) -> list[str]:
    legit_domains = [
        "google.com", "accounts.google.com", "docs.google.com", "drive.google.com",
        "microsoft.com", "login.microsoftonline.com", "portal.azure.com", "learn.microsoft.com",
        "apple.com", "support.apple.com", "icloud.com",
        "amazon.com", "aws.amazon.com", "amazon.co.uk",
        "paypal.com", "developer.paypal.com",
        "github.com", "docs.github.com", "gist.github.com",
        "gitlab.com", "bitbucket.org", "stackoverflow.com", "pypi.org", "npmjs.com",
        "python.org", "docs.python.org", "flask.palletsprojects.com", "scikit-learn.org",
        "wikipedia.org", "en.wikipedia.org", "mozilla.org", "developer.mozilla.org",
        "youtube.com", "reddit.com", "openai.com", "news.ycombinator.com", "medium.com",
        "cloudflare.com", "dash.cloudflare.com", "digitalocean.com", "heroku.com",
        "chase.com", "secure.chase.com", "bankofamerica.com", "wellsfargo.com",
        "nytimes.com", "bbc.co.uk", "reuters.com", "nature.com", "mit.edu", "stanford.edu",
        "usa.gov", "nist.gov", "cisa.gov", "irs.gov", "ncsc.gov.uk",
        "linkedin.com", "dropbox.com", "adobe.com", "netflix.com", "coinbase.com",
        "stripe.com", "dashboard.stripe.com", "twilio.com", "slack.com", "zoom.us",
        "ubuntu.com", "debian.org", "kernel.org", "owasp.org", "cve.mitre.org",
    ]
    legit_paths = [
        "/", "/index.html", "/about", "/pricing", "/contact", "/docs", "/docs/getting-started",
        "/docs/v2/api-reference", "/blog/2026-security-update", "/news/technology/ai-trends",
        "/support/articles/account-settings", "/help/faq", "/products/enterprise-cloud",
        "/login", "/signin", "/account/settings", "/dashboard", "/security/advisories",
        "/releases/tag/v3.1.0", "/search", "/research/publications", "/downloads",
        "/privacy-policy", "/terms-of-service", "/careers/engineering", "/status",
        "/wiki/Network_security", "/watch", "/r/netsec/comments", "/questions/74219",
    ]
    legit_queries = [
        "", "", "",
        "?page=1", "?page=2&sort=desc", "?lang=en-US", "?ref=nav",
        "?q=python+security", "?category=cloud&view=grid", "?utm_source=docs",
        "?tab=overview", "?id=4821", "?version=2.4", "?v=dQw4w9WgXcQ",
    ]
    custom_prefixes = [
        "northstar-logistics.com", "greenleaf-clinic.org", "pacific-university.edu",
        "oakridge-library.org", "metro-transit.gov", "summit-analytics.io",
        "harborview-dental.com", "cedar-publishing.co.uk", "clearwater-energy.com",
        "atlas-robotics.dev", "beacon-research.org", "horizon-media.net",
        "my-portfolio-site.netlify.app", "dev-notes-blog.vercel.app",
        "open-telemetry-demo.pages.dev", "static-docs-preview.github.io",
    ]
    all_domains = legit_domains + custom_prefixes

    urls: set[str] = set()
    while len(urls) < target:
        domain = rng.choice(all_domains)
        scheme = "http" if rng.random() < 0.08 else "https"
        use_www = rng.random() < 0.25 and domain.count(".") == 1
        host = f"www.{domain}" if use_www else domain
        path = rng.choice(legit_paths)
        if rng.random() < 0.25:
            slug = rng.choice(["guide", "report", "overview", "tutorial", "release", "notes"])
            num = rng.randint(10, 999)
            path = f"{path.rstrip('/')}/{slug}-{num}"
        query = rng.choice(legit_queries)
        urls.add(f"{scheme}://{host}{path}{query}")
    return sorted(urls)


def _build_phishing_urls(rng: random.Random, target: int) -> list[str]:
    brands = [
        "paypal", "microsoft", "office365", "apple", "icloud", "google", "gmail",
        "amazon", "netflix", "chase", "wellsfargo", "bankofamerica", "citibank",
        "hsbc", "coinbase", "binance", "metamask", "dhl", "fedex", "usps",
        "linkedin", "adobe", "dropbox", "instagram", "whatsapp", "steam", "steamcommunity",
    ]
    typosquats = [
        "paypa1", "paypai", "rnicrosoft", "micros0ft", "app1e", "g00gle", "arnazon", "amaz0n",
        "netf1ix", "chasse-bank", "c0inbase", "blnance", "dhl-express", "fedx-track",
        "linkedln", "ad0be-cloud", "dr0pbox", "steancommunlty", "steamcommun1ty",
        "faceb00k", "lnstagram", "payp4l", "micr0soft",
    ]
    lure_words = [
        "login", "signin", "verify", "secure", "update", "confirm", "account",
        "security", "suspended", "urgent", "unlock", "validate", "wallet",
        "billing", "invoice", "recovery", "auth", "webscr", "kyc", "refund", "session",
    ]
    abused_tlds = ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "icu", "cfd", "sbs", "info", "com", "net", "ru"]
    abused_hosts = [
        "workers.dev", "pages.dev", "netlify.app", "vercel.app",
        "web.app", "firebaseapp.com", "herokuapp.com", "ngrok-free.app",
    ]
    phish_roots = [
        "verify-account", "secure-portal", "auth-center", "session-check",
        "identity-confirm", "billing-update", "service-alert", "support-desk",
        "claim-reward", "access-restore", "client-validation", "mail-gateway",
    ]
    phish_paths = [
        "/login.php", "/webscr?cmd=_login-run", "/auth/verify-identity",
        "/account/suspended/unlock", "/signin/confirm-password",
        "/secure/billing/update-card", "/oauth2/authorize/redirect",
        "/wallet/connect/seed-phrase", "/parcel/tracking/pay-fee",
        "/document/shared/view-invoice", "/security-alert/validate-session",
        "/signin", "/login", "/verify", "/tradeoffer", "/",
    ]

    urls: set[str] = set()
    while len(urls) < target:
        pattern = rng.choice([
            "brand_subdomain",
            "brand_hyphen_domain",
            "typosquat_short",
            "typosquat_lure",
            "abused_cloud_host",
            "ip_host",
            "at_userinfo",
            "punycode",
            "shortener_lure",
            "deep_subdomains",
            "token_redirect",
        ])
        scheme = "http" if rng.random() < 0.55 else "https"
        brand = rng.choice(brands)
        lure1, lure2 = rng.sample(lure_words, 2)
        tld = rng.choice(abused_tlds)
        root = rng.choice(phish_roots)
        path = rng.choice(phish_paths)
        token = "".join(rng.choices("abcdef0123456789", k=rng.randint(10, 24)))

        if pattern == "brand_subdomain":
            host = f"{brand}.{lure1}-{lure2}.{root}.{tld}"
            url = f"{scheme}://{host}{path}&sid={token}" if "?" in path else f"{scheme}://{host}{path}?token={token}"
        elif pattern == "brand_hyphen_domain":
            host = f"{brand}-{lure1}-{lure2}.{tld}"
            url = f"{scheme}://{host}{path}?session={token}"
        elif pattern == "typosquat_short":
            typo = rng.choice(typosquats)
            short_path = rng.choice(["/signin", "/login", "/verify", "/tradeoffer", "/account"])
            url = f"https://{typo}.{rng.choice(['com', 'net', 'org', 'ru', 'xyz'])}{short_path}"
        elif pattern == "typosquat_lure":
            typo = rng.choice(typosquats)
            host = f"{typo}-{lure1}-{lure2}.{tld}"
            url = f"{scheme}://{host}/{lure2}?id={token[:12]}"
        elif pattern == "abused_cloud_host":
            cloud_host = rng.choice(abused_hosts)
            sub = f"{brand}-{lure1}-{lure2}" if rng.random() < 0.6 else f"{lure1}-{brand}-{rng.randint(10, 99)}"
            short_path = rng.choice(["/", "/login", "/signin", "/verify", "/auth/session"])
            url = f"https://{sub}.{cloud_host}{short_path}"
        elif pattern == "ip_host":
            ip = f"{rng.randint(45, 212)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"
            port = rng.choice(["", ":8080", ":8443", ":8000", ":3000"])
            url = f"http://{ip}{port}/{brand}/{lure1}.php?user={token[:10]}"
        elif pattern == "at_userinfo":
            host = f"www.{brand}.com@{root}-{rng.randint(10, 999)}.{tld}"
            url = f"{scheme}://{host}/{lure1}/{lure2}?next={token}"
        elif pattern == "punycode":
            puny = rng.choice(["xn--pypal-4ve", "xn--microsft-b4a", "xn--pple-43d", "xn--gogle-1qa", "xn--amazn-0qa"])
            host = f"{lure1}.{puny}.{tld}"
            url = f"{scheme}://{host}/{lure2}?ref={token[:12]}"
        elif pattern == "shortener_lure":
            shortener = rng.choice(["bit.ly", "tinyurl.com", "rb.gy", "cutt.ly", "is.gd"])
            slug = f"{brand}-{lure1}-{rng.randint(100, 9999)}"
            url = f"https://{shortener}/{slug}"
        elif pattern == "deep_subdomains":
            host = f"secure.{lure1}.{brand}.com.{lure2}.{root}.{tld}"
            url = f"{scheme}://{host}{path}"
        else:
            host = f"{root}-{rng.randint(100, 999)}.{tld}"
            url = (
                f"{scheme}://{host}//redirect/{brand}/{lure1}"
                f"?continue=http://{lure2}-{brand}.{tld}/auth&key={token}"
            )

        urls.add(url)
    return sorted(urls)


def main() -> None:
    rng = random.Random(42)
    benign = _build_benign_urls(rng, target=2000)
    phishing = _build_phishing_urls(rng, target=2000)

    rows = [(u, "benign") for u in benign] + [(u, "phishing") for u in phishing]
    rng.shuffle(rows)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT_PATH.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "label"])
        writer.writerows(rows)

    print(f"Generated {len(rows)} URLs ({len(benign)} benign, {len(phishing)} phishing) -> {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
