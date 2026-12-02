"""Flask web server, authentication, and threat-analysis APIs for Phishing Detection."""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from pathlib import Path
from typing import Any, Callable

import joblib
from flask import (
    Flask,
    Response,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from email_parser import parse_eml_bytes
from features import (
    analyze_url_indicators,
    extract_urls_from_text,
    sanitize_for_log,
    validate_and_normalize_url,
)
from intel import enrich_domain_live
from storage import (
    DEFAULT_DB_PATH,
    active_backend_name,
    authenticate_user,
    clear_scans,
    create_user,
    get_scan,
    get_telemetry_summary,
    get_user_by_api_key,
    get_user_by_id,
    init_db,
    is_db_ready,
    list_scans,
    record_scan,
    record_scans_batch,
    regenerate_api_key,
    update_takedown_status,
)
from typosquat import (
    generate_typosquats,
    normalize_target_domain,
    resolve_dns_batch,
)

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "model" / "phishing_model.joblib"
META_PATH = BASE_DIR / "model" / "model_meta.json"
SECRET_PATH = BASE_DIR / "data" / ".secret_key"
THRESHOLD = float(os.environ.get("PHISHING_THRESHOLD", "0.5"))
MAX_BULK_URLS = 100
MAX_EML_BYTES = 25 * 1024 * 1024  # 25 MB

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("phishing_detector")


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("FLASK_SECRET_KEY")
    if env_key:
        return env_key
    SECRET_PATH.parent.mkdir(parents=True, exist_ok=True)
    if SECRET_PATH.exists():
        stored = SECRET_PATH.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    SECRET_PATH.write_text(generated, encoding="utf-8")
    return generated


def _compute_risk_level(probability: float, threshold: float) -> str:
    if probability >= max(0.85, threshold):
        return "CRITICAL"
    if probability >= max(0.65, threshold):
        return "HIGH"
    if probability >= threshold:
        return "MEDIUM"
    if probability >= 0.25:
        return "LOW"
    return "MINIMAL"


def _risk_score_1_to_5(probability: float, has_dns: bool = False) -> int:
    score = 1
    if probability >= 0.85:
        score = 5
    elif probability >= 0.65:
        score = 4
    elif probability >= 0.45:
        score = 3
    elif probability >= 0.20:
        score = 2
    if has_dns and score < 5 and probability >= 0.45:
        score = min(5, score + 1)
    return score


def _csv_safe(value: Any) -> str:
    """Prevent spreadsheet formula injection when exporting untrusted URLs to CSV."""
    text = str(value) if value is not None else ""
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def create_app(
    model_path: Path = MODEL_PATH,
    meta_path: Path = META_PATH,
    db_path: Path = DEFAULT_DB_PATH,
    threshold: float = THRESHOLD,
    require_auth: bool = True,
    database_url: str | None = None,
    mongodb_uri: str | None = None,
) -> Flask:
    """Create and configure the hardened Flask application."""
    if not 0.0 < threshold < 1.0:
        raise ValueError(f"THRESHOLD must be between 0 and 1, got {threshold}.")

    if not model_path.exists():
        raise FileNotFoundError(
            f"Model file not found at '{model_path}'. Run 'python train.py' first."
        )

    active_db_url = database_url if database_url is not None else (
        os.environ.get("DATABASE_URL") if db_path == DEFAULT_DB_PATH else None
    )
    active_mongo_uri = mongodb_uri if mongodb_uri is not None else (
        os.environ.get("MONGODB_URI") if db_path == DEFAULT_DB_PATH else None
    )
    db_cfg: dict[str, Any] = {
        "database_url": active_db_url,
        "mongodb_uri": active_mongo_uri,
    }

    model = joblib.load(model_path)
    model_meta: dict[str, Any] = {}
    if meta_path.exists():
        try:
            model_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            model_meta = {}

    init_db(db_path, **db_cfg)

    flask_app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )
    flask_app.config["SECRET_KEY"] = _load_or_create_secret_key()
    flask_app.config["MAX_CONTENT_LENGTH"] = MAX_EML_BYTES
    flask_app.config["JSON_SORT_KEYS"] = False
    flask_app.config["SESSION_COOKIE_HTTPONLY"] = True
    flask_app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    @flask_app.before_request
    def load_current_user() -> None:
        g.current_user = None
        uid = session.get("user_id")
        if isinstance(uid, int):
            g.current_user = get_user_by_id(db_path, uid, **db_cfg)
            if g.current_user is None:
                session.clear()
        if g.current_user is None:
            api_key = request.headers.get("X-API-Key", "")
            if api_key:
                g.current_user = get_user_by_api_key(db_path, api_key, **db_cfg)

    def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if require_auth and g.current_user is None:
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Authentication required."}), 401
                return redirect(url_for("login_page", next=request.path))
            return view(*args, **kwargs)
        return wrapped

    def _current_user_id() -> int | None:
        return g.current_user["id"] if g.current_user else None

    def _score_url(
        raw_url: str,
        *,
        enrich: bool = False,
        include_whois: bool = True,
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        normalized_url, _, validation_error = validate_and_normalize_url(raw_url)
        if validation_error or normalized_url is None:
            return {"url": str(raw_url), "error": validation_error or "Invalid URL."}

        display_url = raw_url.strip()
        proba = float(model.predict_proba([normalized_url])[0][1])
        proba_rounded = round(proba, 4)
        is_phishing = proba >= threshold
        risk_level = _compute_risk_level(proba, threshold)
        analysis = analyze_url_indicators(display_url)
        indicators = list(analysis["indicators"])

        intel_data: dict[str, Any] = {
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
        if enrich:
            intel_data = enrich_domain_live(
                analysis["parsed"].get("host", ""),
                analysis["parsed"].get("registrable_domain", ""),
                include_tls=True,
                include_whois=include_whois,
                timeout=timeout,
            )
            age_days = intel_data.get("domain_age_days")
            if isinstance(age_days, int) and age_days < 30:
                indicators.insert(0, {
                    "id": "newly_registered_domain",
                    "severity": "high",
                    "title": f"Newly registered domain ({age_days} days old)",
                    "detail": "Domains registered within the last 30 days carry elevated phishing risk.",
                })
            if intel_data.get("tls_valid") is False and analysis["parsed"].get("scheme") == "https":
                indicators.insert(0, {
                    "id": "tls_handshake_failed",
                    "severity": "medium",
                    "title": "TLS certificate invalid or unreachable",
                    "detail": "Could not validate an active trusted TLS certificate on port 443.",
                })

        return {
            "url": display_url,
            "normalized_url": normalized_url,
            "probability": proba_rounded,
            "is_phishing": is_phishing,
            "risk_level": risk_level,
            "threshold": threshold,
            "parsed": analysis["parsed"],
            "lexical": analysis["lexical"],
            "intel": intel_data,
            "indicators": indicators,
        }

    def _record_scored(source: str, scored: dict[str, Any]) -> tuple[int, str]:
        intel_data = scored.get("intel") or {}
        return record_scan(
            db_path,
            user_id=_current_user_id(),
            source=source,
            url=scored["url"],
            host=scored["parsed"].get("host", ""),
            registrable_domain=scored["parsed"].get("registrable_domain", ""),
            scheme=scored["parsed"].get("scheme", ""),
            brand=scored["parsed"].get("brand", ""),
            ip_address=intel_data.get("ip_address", "-"),
            hosting_provider=intel_data.get("hosting_provider", "Unknown"),
            probability=scored["probability"],
            is_phishing=scored["is_phishing"],
            risk_level=scored["risk_level"],
            indicators=scored["indicators"],
            **db_cfg,
        )

    def _to_db_row(source: str, scored: dict[str, Any]) -> dict[str, Any]:
        intel_data = scored.get("intel") or {}
        return {
            "user_id": _current_user_id(),
            "source": source,
            "url": scored["url"],
            "host": scored["parsed"].get("host", ""),
            "registrable_domain": scored["parsed"].get("registrable_domain", ""),
            "scheme": scored["parsed"].get("scheme", ""),
            "brand": scored["parsed"].get("brand", ""),
            "ip_address": intel_data.get("ip_address", "-"),
            "hosting_provider": intel_data.get("hosting_provider", "Unknown"),
            "probability": scored["probability"],
            "is_phishing": scored["is_phishing"],
            "risk_level": scored["risk_level"],
            "indicators": scored["indicators"],
        }

    @flask_app.context_processor
    def inject_nav_context() -> dict[str, Any]:
        path = request.path
        if path.startswith("/email"):
            section = "email"
        elif path.startswith("/integrations"):
            section = "integrations"
        else:
            section = "dashboard"
        return {
            "active_path": path,
            "active_section": section,
            "current_user": g.current_user,
            "nav_meta": {
                "dataset_rows": model_meta.get("dataset_rows", 0),
                "holdout_roc_auc": model_meta.get("holdout_roc_auc"),
                "threshold": threshold,
            },
        }

    @flask_app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        if request.path.startswith("/api/") or request.path in ("/predict", "/health"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # --- Public Landing & Auth Routes ---

    @flask_app.get("/")
    def landing_page() -> Any:
        if g.current_user is not None:
            return redirect(url_for("dashboard_page"))
        return render_template("landing.html")

    @flask_app.route("/login", methods=["GET", "POST"])
    def login_page() -> Any:
        if g.current_user is not None and request.method == "GET":
            return redirect(url_for("dashboard_page"))

        error = None
        if request.method == "POST":
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            user = authenticate_user(db_path, email=email, password=password, **db_cfg)
            if user is None:
                error = "Invalid email or password."
            else:
                session["user_id"] = user["id"]
                next_url = request.args.get("next", "")
                if next_url.startswith("/") and not next_url.startswith("//"):
                    return redirect(next_url)
                return redirect(url_for("dashboard_page"))

        return render_template("login.html", error=error)

    @flask_app.route("/register", methods=["GET", "POST"])
    def register_page() -> Any:
        if g.current_user is not None and request.method == "GET":
            return redirect(url_for("dashboard_page"))

        error = None
        if request.method == "POST":
            full_name = request.form.get("full_name", "")
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            user, err = create_user(
                db_path,
                full_name=full_name,
                email=email,
                password=password,
                **db_cfg,
            )
            if err or user is None:
                error = err or "Unable to create account."
            else:
                session["user_id"] = user["id"]
                return redirect(url_for("dashboard_page"))

        return render_template("register.html", error=error)

    @flask_app.route("/logout", methods=["GET", "POST"])
    def logout() -> Any:
        session.clear()
        return redirect(url_for("landing_page"))

    # --- Protected Workspace Pages ---

    @flask_app.get("/dashboard")
    @flask_app.get("/analytics")
    @login_required
    def dashboard_page() -> str:
        return render_template("dashboard.html")

    @flask_app.get("/typosquat")
    @login_required
    def typosquat_page() -> str:
        return render_template("typosquat.html")

    @flask_app.get("/live-scan")
    @flask_app.get("/bulk")
    @login_required
    def live_scan_page() -> str:
        return render_template("live_scan.html")

    @flask_app.get("/all-scans")
    @flask_app.get("/history")
    @login_required
    def all_scans_page() -> str:
        return render_template("all_scans.html")

    @flask_app.get("/email")
    @login_required
    def email_page() -> str:
        return render_template("email.html")

    @flask_app.get("/email-history")
    @login_required
    def email_history_page() -> str:
        return render_template("email_history.html")

    @flask_app.get("/integrations")
    @login_required
    def integrations_page() -> str:
        return render_template("integrations.html")

    # --- JSON APIs ---

    @flask_app.get("/health")
    def health() -> tuple[Response, int]:
        return (
            jsonify(
                {
                    "status": "ok",
                    "model_loaded": True,
                    "db_backend": active_backend_name(active_db_url, active_mongo_uri),
                    "db_ready": is_db_ready(db_path, **db_cfg),
                    "threshold": threshold,
                    "model_meta": {
                        "trained_at_utc": model_meta.get("trained_at_utc"),
                        "dataset_rows": model_meta.get("dataset_rows"),
                        "holdout_roc_auc": model_meta.get("holdout_roc_auc"),
                    },
                }
            ),
            200,
        )

    @flask_app.post("/predict")
    def predict() -> tuple[Response, int]:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or "url" not in payload:
            return jsonify({"error": "Request body must be JSON containing a 'url' field."}), 400

        raw_url = payload.get("url")
        if not isinstance(raw_url, str):
            return jsonify({"error": "URL must be a string."}), 400

        enrich = bool(payload.get("enrich", False))
        result = _score_url(raw_url, enrich=enrich)
        if "error" in result:
            return jsonify({"error": result["error"]}), 400

        source = "api" if request.headers.get("X-API-Key") else "single"
        scan_id, created_at = _record_scored(source, result)
        result["scan_id"] = scan_id
        result["created_at"] = created_at

        logger.info(
            "predict host=%s is_phishing=%s prob=%.4f risk=%s enrich=%s",
            sanitize_for_log(result["parsed"].get("host", "")),
            result["is_phishing"],
            result["probability"],
            result["risk_level"],
            enrich,
        )
        return jsonify(result), 200

    @flask_app.post("/api/bulk")
    @login_required
    def api_bulk() -> tuple[Response, int]:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("urls"), list):
            return jsonify({"error": "Request body must be JSON containing a 'urls' array."}), 400

        raw_list = [str(u).strip() for u in payload["urls"] if isinstance(u, str) and u.strip()]
        if not raw_list:
            return jsonify({"error": "Provide at least one non-empty URL."}), 400
        if len(raw_list) > MAX_BULK_URLS:
            return jsonify({"error": f"Maximum {MAX_BULK_URLS} URLs per scan batch."}), 400

        enrich = bool(payload.get("enrich", False))
        try:
            timeout = max(1.0, min(float(payload.get("timeout", 2.0)), 6.0))
        except (TypeError, ValueError):
            timeout = 2.0

        unique_urls = list(dict.fromkeys(raw_list))
        source_name = "single" if len(unique_urls) == 1 else "bulk"

        # Score concurrently when live DNS/TLS/WHOIS enrichment is enabled
        if enrich and len(unique_urls) > 1:
            include_whois = len(unique_urls) <= 10
            with ThreadPoolExecutor(max_workers=min(8, len(unique_urls))) as pool:
                results = list(
                    pool.map(
                        lambda u: _score_url(u, enrich=True, include_whois=include_whois, timeout=timeout),
                        unique_urls,
                    )
                )
        else:
            results = [_score_url(item, enrich=enrich, timeout=timeout) for item in unique_urls]

        db_rows: list[dict[str, Any]] = []
        phishing_count = 0
        safe_count = 0
        invalid_count = 0

        for scored in results:
            if "error" in scored:
                invalid_count += 1
                continue
            if scored["is_phishing"]:
                phishing_count += 1
            else:
                safe_count += 1
            db_rows.append(_to_db_row(source_name, scored))

        record_scans_batch(db_path, db_rows, **db_cfg)
        logger.info(
            "bulk_scan source=%s total=%d phishing=%d safe=%d invalid=%d enrich=%s",
            source_name,
            len(results),
            phishing_count,
            safe_count,
            invalid_count,
            enrich,
        )

        return (
            jsonify(
                {
                    "summary": {
                        "total": len(results),
                        "phishing": phishing_count,
                        "safe": safe_count,
                        "invalid": invalid_count,
                    },
                    "results": results,
                }
            ),
            200,
        )

    @flask_app.post("/api/typosquat")
    @login_required
    def api_typosquat() -> tuple[Response, int]:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("domain"), str):
            return jsonify({"error": "Request body must be JSON with a 'domain' string."}), 400

        domain, err = normalize_target_domain(payload["domain"])
        if err or not domain:
            return jsonify({"error": err or "Invalid domain."}), 400

        resolve_dns = bool(payload.get("resolve_dns", False))
        variants = generate_typosquats(domain, max_results=28)
        variant_domains = [v["domain"] for v in variants]
        dns_map = resolve_dns_batch(variant_domains) if resolve_dns else {}

        rows: list[dict[str, Any]] = []
        phish_count = 0
        suspicious_count = 0
        active_dns_count = 0

        for v in variants:
            cand_domain = v["domain"]
            scored = _score_url(f"https://{cand_domain}/")
            prob = float(scored.get("probability", 0.0))
            dns_info = dns_map.get(cand_domain, {"ip_address": "-", "name_server": "-", "mx_records": False})
            has_dns = dns_info["ip_address"] != "-" or dns_info["name_server"] != "-"
            if has_dns:
                active_dns_count += 1

            risk_1_5 = _risk_score_1_to_5(prob, has_dns=has_dns)
            if scored.get("is_phishing"):
                verdict = "Phish"
                phish_count += 1
            elif prob >= 0.25 or has_dns:
                verdict = "Suspicious"
                suspicious_count += 1
            else:
                verdict = "Low Risk"

            scan_id = 0
            if "error" not in scored:
                scored["intel"] = {
                    "ip_address": dns_info["ip_address"],
                    "hosting_provider": "Unknown",
                }
                scan_id, _ = _record_scored("typosquat", scored)

            rows.append({
                "scan_id": scan_id,
                "source_url": cand_domain,
                "ip_address": dns_info["ip_address"],
                "name_server": dns_info["name_server"],
                "construction": v["construction"],
                "mx_records": bool(dns_info["mx_records"]),
                "risk_score": risk_1_5,
                "verdict": verdict,
                "takedown_status": "-",
                "probability": prob,
                "is_phishing": bool(scored.get("is_phishing")),
                "risk_level": scored.get("risk_level", "LOW"),
                "indicators": scored.get("indicators", []),
            })

        rows.sort(key=lambda r: (r["risk_score"], r["probability"]), reverse=True)

        logger.info(
            "typosquat domain=%s variants=%d phish=%d dns=%s",
            sanitize_for_log(domain),
            len(rows),
            phish_count,
            resolve_dns,
        )

        return (
            jsonify(
                {
                    "target_domain": domain,
                    "resolve_dns": resolve_dns,
                    "summary": {
                        "total": len(rows),
                        "phish": phish_count,
                        "suspicious": suspicious_count,
                        "active_dns": active_dns_count,
                    },
                    "variants": rows,
                }
            ),
            200,
        )

    @flask_app.post("/api/takedown/<int:scan_id>")
    @login_required
    def api_takedown(scan_id: int) -> tuple[Response, int]:
        payload = request.get_json(silent=True) or {}
        status = str(payload.get("status", "Contacted"))
        if not update_takedown_status(db_path, scan_id, status, **db_cfg):
            return jsonify({"error": "Invalid status or scan record not found."}), 400
        return jsonify({"scan_id": scan_id, "takedown_status": status}), 200

    @flask_app.post("/api/extract-email")
    @login_required
    def api_extract_email() -> tuple[Response, int]:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
            return jsonify({"error": "Request body must be JSON containing a 'text' string."}), 400

        raw_text = payload["text"]
        if not raw_text.strip():
            return jsonify({"error": "Message text cannot be empty."}), 400
        if len(raw_text) > 200_000:
            return jsonify({"error": "Message text exceeds 200,000 characters."}), 400

        extracted = extract_urls_from_text(raw_text, max_urls=MAX_BULK_URLS)
        return _score_extracted_email_urls(extracted)

    @flask_app.post("/api/scan-eml")
    @login_required
    def api_scan_eml() -> tuple[Response, int]:
        if "file" not in request.files:
            return jsonify({"error": "Upload an .eml file using the 'file' form field."}), 400
        uploaded = request.files["file"]
        filename = (uploaded.filename or "").strip()
        if not filename:
            return jsonify({"error": "No file selected."}), 400
        if not filename.lower().endswith(".eml"):
            return jsonify({"error": "Only .eml email files are supported."}), 400

        raw_bytes = uploaded.read(MAX_EML_BYTES + 1)
        if len(raw_bytes) > MAX_EML_BYTES:
            return jsonify({"error": "File exceeds 25 MB limit."}), 400
        if not raw_bytes:
            return jsonify({"error": "Uploaded .eml file is empty."}), 400

        parsed_eml = parse_eml_bytes(raw_bytes, max_urls=MAX_BULK_URLS)
        return _score_extracted_email_urls(
            parsed_eml["urls"],
            extra={
                "filename": sanitize_for_log(filename, max_len=120),
                "headers": parsed_eml["headers"],
                "email_signals": parsed_eml["email_signals"],
                "attachments": parsed_eml["attachments"],
            },
        )

    def _score_extracted_email_urls(
        extracted: list[str],
        extra: dict[str, Any] | None = None,
    ) -> tuple[Response, int]:
        results: list[dict[str, Any]] = []
        db_rows: list[dict[str, Any]] = []
        phishing_count = 0
        safe_count = 0
        invalid_count = 0

        for item in extracted:
            scored = _score_url(item)
            results.append(scored)
            if "error" in scored:
                invalid_count += 1
                continue
            if scored["is_phishing"]:
                phishing_count += 1
            else:
                safe_count += 1
            db_rows.append(_to_db_row("email", scored))

        record_scans_batch(db_path, db_rows, **db_cfg)
        logger.info(
            "email_scan urls=%d phishing=%d safe=%d",
            len(results),
            phishing_count,
            safe_count,
        )

        body: dict[str, Any] = {
            "summary": {
                "total": len(results),
                "phishing": phishing_count,
                "safe": safe_count,
                "invalid": invalid_count,
            },
            "results": results,
        }
        if extra:
            body.update(extra)
        return jsonify(body), 200

    @flask_app.get("/api/history")
    @login_required
    def api_history() -> tuple[Response, int]:
        q = request.args.get("q", "")
        verdict = request.args.get("verdict", "")
        risk = request.args.get("risk", "")
        source = request.args.get("source", "")
        try:
            days = int(request.args.get("days", "0")) or None
        except ValueError:
            days = None
        try:
            limit = int(request.args.get("limit", "100"))
        except ValueError:
            limit = 100

        rows = list_scans(
            db_path,
            user_id=_current_user_id(),
            query=q,
            verdict=verdict,
            risk=risk,
            source=source,
            days=days,
            limit=limit,
            **db_cfg,
        )
        return jsonify({"count": len(rows), "scans": rows}), 200

    @flask_app.get("/api/history/<int:scan_id>")
    @login_required
    def api_history_item(scan_id: int) -> tuple[Response, int]:
        row = get_scan(db_path, scan_id, **db_cfg)
        if row is None:
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify(row), 200

    @flask_app.get("/api/history/export")
    @login_required
    def api_history_export() -> Response:
        q = request.args.get("q", "")
        verdict = request.args.get("verdict", "")
        risk = request.args.get("risk", "")
        source = request.args.get("source", "")
        try:
            days = int(request.args.get("days", "0")) or None
        except ValueError:
            days = None
        rows = list_scans(
            db_path,
            user_id=_current_user_id(),
            query=q,
            verdict=verdict,
            risk=risk,
            source=source,
            days=days,
            limit=500,
            **db_cfg,
        )

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "id", "created_at", "source", "verdict", "risk_level",
            "probability", "brand", "ip_address", "hosting_provider",
            "takedown_status", "host", "registrable_domain", "url",
        ])
        for row in rows:
            writer.writerow([
                row["id"],
                row["created_at"],
                row["source"],
                "phishing" if row["is_phishing"] else "safe",
                row["risk_level"],
                row["probability"],
                _csv_safe(row["brand"]),
                _csv_safe(row["ip_address"]),
                _csv_safe(row["hosting_provider"]),
                _csv_safe(row["takedown_status"]),
                _csv_safe(row["host"]),
                _csv_safe(row["registrable_domain"]),
                _csv_safe(row["url"]),
            ])

        return Response(
            buf.getvalue(),
            mimetype="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="phishing_detection_scans.csv"',
                "Cache-Control": "no-store",
            },
        )

    @flask_app.post("/api/history/clear")
    @login_required
    def api_history_clear() -> tuple[Response, int]:
        deleted = clear_scans(db_path, user_id=_current_user_id(), **db_cfg)
        logger.info("history_cleared deleted=%d", deleted)
        return jsonify({"deleted": deleted}), 200

    @flask_app.get("/api/analytics")
    @login_required
    def api_analytics() -> tuple[Response, int]:
        try:
            days = int(request.args.get("days", "0")) or None
        except ValueError:
            days = None
        telemetry = get_telemetry_summary(
            db_path,
            user_id=_current_user_id(),
            days=days,
            **db_cfg,
        )
        return jsonify({"telemetry": telemetry, "model_meta": model_meta, "threshold": threshold}), 200

    @flask_app.post("/api/api-key/regenerate")
    @login_required
    def api_regenerate_key() -> tuple[Response, int]:
        if g.current_user is None:
            return jsonify({"error": "Authentication required."}), 401
        new_key = regenerate_api_key(db_path, g.current_user["id"], **db_cfg)
        return jsonify({"api_key": new_key}), 200

    @flask_app.errorhandler(400)
    def handle_bad_request(_exc: Exception) -> tuple[Response, int]:
        return jsonify({"error": "Bad request."}), 400

    @flask_app.errorhandler(404)
    def handle_not_found(_exc: Exception) -> tuple[Response, int]:
        return jsonify({"error": "Endpoint not found."}), 404

    @flask_app.errorhandler(405)
    def handle_method_not_allowed(_exc: Exception) -> tuple[Response, int]:
        return jsonify({"error": "Method not allowed."}), 405

    @flask_app.errorhandler(413)
    def handle_payload_too_large(_exc: Exception) -> tuple[Response, int]:
        return jsonify({"error": "Request payload too large."}), 413

    @flask_app.errorhandler(500)
    def handle_internal_error(_exc: Exception) -> tuple[Response, int]:
        return jsonify({"error": "Internal server error."}), 500

    return flask_app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5001"))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
