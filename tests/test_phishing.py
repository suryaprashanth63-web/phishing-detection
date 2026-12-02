"""Automated security and functional tests for Phishing Detection."""

from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path

from app import create_app
from email_parser import parse_eml_bytes
from features import (
    MAX_URL_LENGTH,
    analyze_url_indicators,
    extract_lexical_features,
    extract_urls_from_text,
    validate_and_normalize_url,
)
from intel import infer_hosting_provider, is_public_ip
from storage import (
    _adapt_sql,
    _build_mongo_scan_filter,
    _mongo_uri_diagnostics,
    active_backend_name,
    is_mongo_uri,
    is_postgres_url,
    normalize_database_url,
    normalize_mongodb_uri,
)
from typosquat import generate_typosquats, normalize_target_domain


class UrlValidationTests(unittest.TestCase):
    def test_rejects_empty_and_non_string(self) -> None:
        for bad in ["", "   ", None, 123]:
            norm, parsed, err = validate_and_normalize_url(bad)
            self.assertIsNone(norm)
            self.assertIsNone(parsed)
            self.assertIsNotNone(err)

    def test_rejects_too_long_url(self) -> None:
        too_long = "https://example.com/" + ("a" * MAX_URL_LENGTH)
        norm, _, err = validate_and_normalize_url(too_long)
        self.assertIsNone(norm)
        self.assertIn("maximum length", err or "")

    def test_rejects_control_chars_and_whitespace(self) -> None:
        for bad in [
            "https://example.com/\nX-Injected: true",
            "https://example.com/a\x00b",
            "https://example.com/path with space",
        ]:
            norm, _, err = validate_and_normalize_url(bad)
            self.assertIsNone(norm)
            self.assertIsNotNone(err)

    def test_rejects_dangerous_schemes(self) -> None:
        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///C:/Windows/System32",
            "vbscript:msgbox(1)",
        ]:
            norm, _, err = validate_and_normalize_url(bad)
            self.assertIsNone(norm)
            self.assertIn("scheme", (err or "").lower())

    def test_normalizes_bare_domain(self) -> None:
        norm, parsed, err = validate_and_normalize_url("example.com/login")
        self.assertIsNone(err)
        self.assertEqual(norm, "http://example.com/login")
        self.assertEqual(parsed.hostname, "example.com")


class FeatureAndModuleTests(unittest.TestCase):
    def test_ssrf_guard_blocks_private_ips(self) -> None:
        for ip in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1"]:
            self.assertFalse(is_public_ip(ip), msg=ip)
        self.assertTrue(is_public_ip("8.8.8.8"))

    def test_hosting_provider_inference(self) -> None:
        self.assertEqual(
            infer_hosting_provider("microsoft-auth.workers.dev"),
            "Cloudflare Workers",
        )
        self.assertEqual(
            infer_hosting_provider("app.netlify.app"),
            "Netlify",
        )

    def test_brand_impersonation_flagged_only_off_official_domain(self) -> None:
        official = analyze_url_indicators("https://accounts.google.com/signin")
        official_ids = {item["id"] for item in official["indicators"]}
        self.assertNotIn("brand_impersonation", official_ids)

        spoofed = analyze_url_indicators(
            "http://google-signin.verify-account.xyz/auth/login"
        )
        spoofed_ids = {item["id"] for item in spoofed["indicators"]}
        self.assertIn("brand_impersonation", spoofed_ids)
        self.assertIn("suspicious_tld", spoofed_ids)

    def test_detects_typosquatting_and_abused_hosting(self) -> None:
        for typo_url in [
            "https://paypa1.com/signin",
            "https://steamcommun1ty.com/tradeoffer",
            "http://amaz0n-order-track.ru/verify",
        ]:
            feats = extract_lexical_features(typo_url)
            self.assertEqual(feats["brand_typosquat"], 1.0, msg=typo_url)

        cloud_feats = extract_lexical_features("https://microsoft-auth-session.workers.dev/")
        self.assertEqual(cloud_feats["is_abused_hosting"], 1.0)
        self.assertEqual(cloud_feats["brand_impersonation"], 1.0)

    def test_detects_ip_userinfo_and_punycode(self) -> None:
        feats_ip = extract_lexical_features("http://192.168.10.25:8080/login")
        self.assertEqual(feats_ip["has_ip_host"], 1.0)
        self.assertEqual(feats_ip["has_nonstandard_port"], 1.0)

        feats_at = extract_lexical_features("https://paypal.com@evil-login.top/auth")
        self.assertEqual(feats_at["has_at_symbol"], 1.0)
        self.assertEqual(feats_at["has_suspicious_tld"], 1.0)

        feats_puny = extract_lexical_features("https://xn--pypal-4ve.com/signin")
        self.assertEqual(feats_puny["has_punycode"], 1.0)

    def test_extracts_unique_urls_from_email_text(self) -> None:
        text = (
            "Alert: review https://paypa1.com/signin). Also visit "
            "https://docs.python.org/3/ and https://paypa1.com/signin."
        )
        urls = extract_urls_from_text(text)
        self.assertEqual(urls, ["https://paypa1.com/signin", "https://docs.python.org/3/"])

    def test_typosquat_generator(self) -> None:
        domain, err = normalize_target_domain("https://www.amazon.com/gp/cart")
        self.assertIsNone(err)
        self.assertEqual(domain, "amazon.com")
        variants = generate_typosquats("amazon.com", max_results=20)
        self.assertEqual(len(variants), 20)
        constructions = {v["construction"] for v in variants}
        self.assertIn("Letter replacement", constructions)
        self.assertIn("Letter addition", constructions)

    def test_eml_parser_extracts_signals_and_links(self) -> None:
        raw_eml = (
            b"From: Support <noreply@paypal.com>\r\n"
            b"To: user@example.com\r\n"
            b"Reply-To: attacker@evil-verify.xyz\r\n"
            b"Authentication-Results: mx.example.com; spf=fail\r\n"
            b"Subject: Urgent Action Required\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<html><body><a href="https://paypa1.com/signin">Verify</a></body></html>'
        )
        parsed = parse_eml_bytes(raw_eml)
        self.assertEqual(parsed["urls"], ["https://paypa1.com/signin"])
        titles = [s["title"] for s in parsed["email_signals"]]
        self.assertTrue(any("Reply-To" in t for t in titles))
        self.assertTrue(any("SPF" in t for t in titles))

    def test_database_url_normalization(self) -> None:
        self.assertIsNone(normalize_database_url(""))
        self.assertFalse(is_postgres_url(None))
        norm = normalize_database_url("postgres://user:pass@aws-0-ap-south-1.pooler.supabase.com:5432/postgres")
        self.assertEqual(
            norm,
            "postgresql://user:pass@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require",
        )
        self.assertTrue(is_postgres_url(norm))
        self.assertEqual(_adapt_sql("SELECT * FROM users WHERE id = ?", True), "SELECT * FROM users WHERE id = %s")

    def test_mongodb_uri_and_filter_escaping(self) -> None:
        self.assertIsNone(normalize_mongodb_uri(""))
        self.assertFalse(is_mongo_uri("https://example.com"))
        uri = "mongodb+srv://user:pass@cluster0.abcd.mongodb.net/?retryWrites=true&w=majority"
        self.assertTrue(is_mongo_uri(uri))
        self.assertIn("authSource=admin", normalize_mongodb_uri(uri) or "")
        self.assertEqual(active_backend_name(None, uri), "mongodb")
        self.assertEqual(active_backend_name("postgres://u:p@h:5432/db", None), "postgres")
        self.assertEqual(active_backend_name(None, None), "sqlite")

        filt = _build_mongo_scan_filter(query="evil.com/a+b", verdict="phishing")
        regex_val = filt["$and"][0]["$or"][0]["url"]["$regex"]
        self.assertEqual(regex_val, r"evil\.com/a\+b")

        diag = _mongo_uri_diagnostics("mongodb+srv://phishadmin:SuperSecret123@cluster0.znlakvb.mongodb.net/")
        self.assertIn("user='phishadmin'", diag)
        self.assertNotIn("SuperSecret123", diag)


class FlaskAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test_scans.db"
        self.app = create_app(db_path=self.db_path)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _register_and_login(self) -> None:
        resp = self.client.post(
            "/register",
            data={
                "full_name": "Surya Prashant",
                "email": "surya@example.com",
                "password": "Password123!",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)

    def test_missing_model_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            create_app(model_path=Path("model/does_not_exist.joblib"), db_path=self.db_path)

    def test_auth_flow_and_protected_routes(self) -> None:
        # Unauthenticated landing works; dashboard redirects to /login; API returns 401
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/api/history").status_code, 401)

        self._register_and_login()

        for route in [
            "/dashboard",
            "/typosquat",
            "/live-scan",
            "/all-scans",
            "/email",
            "/email-history",
            "/integrations",
        ]:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200, msg=route)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
            self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))

        # Logout and login again
        self.client.get("/logout")
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        login_resp = self.client.post(
            "/login",
            data={"email": "surya@example.com", "password": "Password123!"},
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

    def test_health_endpoint(self) -> None:
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["model_loaded"])
        self.assertEqual(data["db_backend"], "sqlite")
        self.assertTrue(data["db_ready"])

    def test_predict_real_world_benign_and_phishing_urls(self) -> None:
        benign_samples = [
            "https://docs.python.org/3/library/urllib.parse.html",
            "https://accounts.google.com/signin",
            "https://github.com/pallets/flask",
            "https://www.youtube.com/watch?v=abc123",
            "https://en.wikipedia.org/wiki/Phishing",
        ]
        for url in benign_samples:
            resp = self.client.post("/predict", json={"url": url})
            self.assertEqual(resp.status_code, 200, msg=url)
            data = resp.get_json()
            self.assertFalse(data["is_phishing"], msg=f"False positive on {url}: {data}")
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")

        phishing_samples = [
            "http://paypal-secure-login.verify-account.xyz/webscr?cmd=_login",
            "http://185.220.101.44:8080/microsoft/login.php",
            "https://www.apple.com@secure-verify-portal.top/signin",
            "https://paypa1.com/signin",
            "https://microsoft-auth-session.workers.dev/",
            "https://steamcommun1ty.com/tradeoffer",
        ]
        for url in phishing_samples:
            resp = self.client.post("/predict", json={"url": url})
            self.assertEqual(resp.status_code, 200, msg=url)
            data = resp.get_json()
            self.assertTrue(data["is_phishing"], msg=f"Missed phishing {url}: {data}")
            self.assertGreater(len(data["indicators"]), 0)

    def test_typosquat_takedown_and_eml_apis(self) -> None:
        self._register_and_login()
        typo_resp = self.client.post(
            "/api/typosquat",
            json={"domain": "amazon.com", "resolve_dns": False},
        )
        self.assertEqual(typo_resp.status_code, 200)
        typo_data = typo_resp.get_json()
        self.assertEqual(typo_data["target_domain"], "amazon.com")
        self.assertGreater(typo_data["summary"]["total"], 10)
        self.assertGreater(typo_data["summary"]["phish"], 0)

        first_phish = next(v for v in typo_data["variants"] if v["verdict"] == "Phish")
        td_resp = self.client.post(
            f"/api/takedown/{first_phish['scan_id']}",
            json={"status": "Contacted"},
        )
        self.assertEqual(td_resp.status_code, 200)
        self.assertEqual(td_resp.get_json()["takedown_status"], "Contacted")

        raw_eml = (
            b"From: Security <alert@paypal.com>\r\n"
            b"Reply-To: evil@scam-domain.xyz\r\n"
            b"Subject: Verify account\r\n\r\n"
            b"Click https://paypa1.com/signin immediately.\r\n"
        )
        eml_resp = self.client.post(
            "/api/scan-eml",
            data={"file": (io.BytesIO(raw_eml), "phish.eml")},
            content_type="multipart/form-data",
        )
        self.assertEqual(eml_resp.status_code, 200)
        eml_data = eml_resp.get_json()
        self.assertEqual(eml_data["summary"]["phishing"], 1)
        self.assertGreater(len(eml_data["email_signals"]), 0)

        bad_ext = self.client.post(
            "/api/scan-eml",
            data={"file": (io.BytesIO(b"hello"), "notes.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_ext.status_code, 400)

    def test_bulk_email_history_analytics_and_apikey_flow(self) -> None:
        self._register_and_login()

        regen = self.client.post("/api/api-key/regenerate")
        self.assertEqual(regen.status_code, 200)
        new_key = regen.get_json()["api_key"]
        self.assertTrue(new_key.startswith("pd_"))

        bulk_resp = self.client.post(
            "/api/bulk",
            json={
                "urls": [
                    "https://openai.com/research",
                    "https://paypa1.com/signin",
                    "javascript:alert(1)",
                ]
            },
        )
        self.assertEqual(bulk_resp.status_code, 200)
        bulk_data = bulk_resp.get_json()
        self.assertEqual(bulk_data["summary"], {"total": 3, "phishing": 1, "safe": 1, "invalid": 1})

        email_resp = self.client.post(
            "/api/extract-email",
            json={
                "text": "Urgent: sign in at https://netflix-billing-update.netlify.app/ or visit https://github.com/python"
            },
        )
        self.assertEqual(email_resp.status_code, 200)
        email_data = email_resp.get_json()
        self.assertEqual(email_data["summary"]["total"], 2)
        self.assertEqual(email_data["summary"]["phishing"], 1)
        self.assertEqual(email_data["summary"]["safe"], 1)

        hist_resp = self.client.get("/api/history?verdict=phishing")
        self.assertEqual(hist_resp.status_code, 200)
        hist_data = hist_resp.get_json()
        self.assertEqual(hist_data["count"], 2)

        analytics_resp = self.client.get("/api/analytics")
        self.assertEqual(analytics_resp.status_code, 200)
        analytics_data = analytics_resp.get_json()
        self.assertEqual(analytics_data["telemetry"]["total_scans"], 4)
        self.assertEqual(analytics_data["telemetry"]["phishing_count"], 2)

        export_resp = self.client.get("/api/history/export")
        self.assertEqual(export_resp.status_code, 200)
        self.assertIn("text/csv", export_resp.headers.get("Content-Type", ""))

        clear_resp = self.client.post("/api/history/clear")
        self.assertEqual(clear_resp.status_code, 200)
        self.assertEqual(clear_resp.get_json()["deleted"], 4)

    def test_predict_validation_errors(self) -> None:
        cases = [
            {},
            {"url": ""},
            {"url": "javascript:alert(1)"},
            {"url": "https://example.com/" + ("x" * MAX_URL_LENGTH)},
        ]
        for payload in cases:
            resp = self.client.post("/predict", json=payload)
            self.assertEqual(resp.status_code, 400, msg=str(payload))
            data = resp.get_json()
            self.assertIn("error", data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
