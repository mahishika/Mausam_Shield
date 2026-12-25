"""Public API Service (used by both api-main and api-standby). Read-only public DB access."""

import json
import os
from datetime import datetime, timezone

import requests
from flask import Flask, jsonify, request, send_from_directory

from services.common.config import Settings
from services.common.crypto import verify_payload_signature
from services.common.db import get_public_db, init_db, utc_now
from services.common.models import get_state
from services.common.security import safe_outbound_post

ALLOWED_RADAR_FILES = {"radar_india.svg", "satellite_india.svg"}


def _age_hours(iso_ts: str) -> float:
    try:
        dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
    except Exception:
        return 999.0


def _age_minutes(iso_ts: str) -> int:
    try:
        dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 60))
    except Exception:
        return 99999


def _human_age(iso_ts: str, lang: str = "en") -> str:
    mins = _age_minutes(iso_ts)
    if mins >= 99999:
        return "अज्ञात" if lang == "hi" else "unknown"
    if mins == 0:
        return "अभी-अभी अपडेट" if lang == "hi" else "just now"
    if mins < 60:
        return f"{mins} मिनट पहले" if lang == "hi" else f"{mins} min ago"
    hrs = mins // 60
    rem = mins % 60
    if lang == "hi":
        return f"{hrs} घंटे {rem} मि. पहले" if rem else f"{hrs} घंटे पहले"
    return f"{hrs}h {rem}m ago" if rem else f"{hrs}h ago"


def create_app(service_role: str = "api-main") -> Flask:
    app = Flask(__name__)

    def _is_isolated() -> bool:
        try:
            isolated = json.loads(get_state("isolated_services", "[]"))
            return service_role in isolated
        except Exception:
            return False

    @app.route("/health", methods=["GET"])
    def health():
        if _is_isolated():
            return (
                jsonify(
                    {
                        "status": "isolated",
                        "service": service_role,
                        "reason": "Container isolated by MausamShield Monitor",
                    }
                ),
                503,
            )
        return jsonify({"status": "ok", "service": service_role, "time": utc_now()})

    @app.route("/api/weather", methods=["GET"])
    def get_weather():
        if _is_isolated():
            return jsonify({"error": "Service isolated"}), 503

        city_filter = (request.args.get("city") or "").strip()
        low_data = request.args.get("low_data", "false").lower() == "true"

        with get_public_db() as conn:
            if city_filter:
                rows = conn.execute(
                    "SELECT * FROM weather_cache WHERE LOWER(city) = LOWER(?)",
                    (city_filter,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM weather_cache ORDER BY city").fetchall()

            state_rows = {
                r["key"]: r["value"]
                for r in conn.execute("SELECT key, value FROM system_state").fetchall()
            }

        cities = []
        for r in rows:
            item = {
                "city": r["city"],
                "state": r["state"],
                "lat": r["lat"],
                "lon": r["lon"],
                "temp_c": r["temp_c"],
                "feels_like_c": r["feels_like_c"],
                "humidity": r["humidity"],
                "wind_kph": r["wind_kph"],
                "aqi": r["aqi"] if "aqi" in r.keys() else 75,
                "uv_index": r["uv_index"] if "uv_index" in r.keys() else 5.0,
                "precip_mm": r["precip_mm"] if "precip_mm" in r.keys() else 0.0,
                "condition_en": r["condition_en"],
                "condition_hi": r["condition_hi"],
                "source": r["source"],
                "updated_at": r["updated_at"],
                "age_hours": round(_age_hours(r["updated_at"]), 2),
            }
            if not low_data:
                item["forecast"] = json.loads(r["forecast_json"])
            cities.append(item)

        return jsonify(
            {
                "served_by": service_role,
                "active_api": state_rows.get("active_api", "api-main"),
                "low_data": low_data,
                "last_sync_at": state_rows.get("last_sync_at", ""),
                "server_time": utc_now(),
                "age_minutes": _age_minutes(state_rows.get("last_sync_at", "")),
                "warnings_verified": state_rows.get("warnings_verified", "true") == "true",
                "degraded_mode": state_rows.get("degraded_mode", "false") == "true",
                "cities": cities,
            }
        )

    @app.route("/api/warnings", methods=["GET"])
    def get_warnings():
        if _is_isolated():
            return jsonify({"error": "Service isolated"}), 503

        city_filter = (request.args.get("city") or "").strip()
        with get_public_db() as conn:
            if city_filter:
                rows = conn.execute(
                    "SELECT * FROM warnings WHERE LOWER(city) = LOWER(?) ORDER BY id DESC",
                    (city_filter,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM warnings ORDER BY id DESC").fetchall()
            pk_rows = {
                r["key"]: r["value"]
                for r in conn.execute(
                    "SELECT key, value FROM system_state WHERE key IN ('ed25519_public_key', 'ed25519_fingerprint')"
                ).fetchall()
            }

        pub_key_hex = pk_rows.get("ed25519_public_key") or None
        items = []
        for r in rows:
            payload = {
                "city": r["city"],
                "severity": r["severity"],
                "title_en": r["title_en"],
                "source": r["source"],
                "issued_at": r["issued_at"],
            }
            sig_ok = bool(r["verified"]) and verify_payload_signature(
                payload, r["signature"], public_key_hex=pub_key_hex
            )
            items.append(
                {
                    "id": r["id"],
                    "city": r["city"],
                    "severity": r["severity"],
                    "title_en": r["title_en"],
                    "title_hi": r["title_hi"],
                    "body_en": r["body_en"],
                    "body_hi": r["body_hi"],
                    "source": r["source"],
                    "issued_at": r["issued_at"],
                    "expires_at": r["expires_at"],
                    "signature_short": r["signature"][:16] + "...",
                    "signature": r["signature"],
                    "payload": payload,
                    "verified": sig_ok,
                }
            )

        return jsonify(
            {
                "served_by": service_role,
                "algorithm": "Ed25519",
                "public_key_fingerprint": pk_rows.get("ed25519_fingerprint", ""),
                "warnings": items,
            }
        )

    @app.route("/api/public-key", methods=["GET"])
    def get_public_key():
        with get_public_db() as conn:
            rows = {
                r["key"]: r["value"]
                for r in conn.execute(
                    "SELECT key, value FROM system_state WHERE key IN ('ed25519_public_key', 'ed25519_fingerprint')"
                ).fetchall()
            }
        return jsonify(
            {
                "algorithm": "Ed25519",
                "public_key_hex": rows.get("ed25519_public_key", ""),
                "fingerprint": rows.get("ed25519_fingerprint", ""),
            }
        )

    @app.route("/metrics", methods=["GET"])
    def metrics():
        with get_public_db() as conn:
            city_count = conn.execute("SELECT COUNT(*) FROM weather_cache").fetchone()[0]
            warn_count = conn.execute("SELECT COUNT(*) FROM warnings WHERE verified = 1").fetchone()[0]
            state_rows = {
                r["key"]: r["value"]
                for r in conn.execute("SELECT key, value FROM system_state").fetchall()
            }
        active_main = 1 if state_rows.get("active_api", "api-main") == "api-main" else 0
        shield_on = 1 if state_rows.get("shield_enabled", "true") == "true" else 0
        lines = [
            f'mausam_cities_cached {city_count}',
            f'mausam_verified_warnings {warn_count}',
            f'mausam_active_primary {active_main}',
            f'mausam_shield_enabled {shield_on}',
        ]
        return "\n".join(lines) + "\n", 200, {"Content-Type": "text/plain; charset=utf-8"}

    @app.route("/api/radar/<path:filename>", methods=["GET"])
    def get_radar(filename: str):
        if _is_isolated():
            return jsonify({"error": "Service isolated"}), 503
        if filename not in ALLOWED_RADAR_FILES:
            return jsonify({"error": "File not allowed"}), 404
        return send_from_directory(Settings.PUBLIC_RADAR_DIR, filename, mimetype="image/svg+xml")

    @app.route("/api/status", methods=["GET"])
    def get_status():
        with get_public_db() as conn:
            state_rows = {
                r["key"]: r["value"]
                for r in conn.execute("SELECT key, value FROM system_state").fetchall()
            }
            notices = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, stage, title, started_at, contained_at, resolved_at, data_exposure_approved, data_lost_rows FROM public_notices ORDER BY id DESC LIMIT 5"
                ).fetchall()
            ]

        sanitized_notices = []
        for n in notices:
            loss_status = "unverified"
            if n["data_lost_rows"] == 0:
                loss_status = "verified_zero_loss"
            elif n["data_lost_rows"] > 0:
                loss_status = f"verified_{n['data_lost_rows']}_rows_lost"

            sanitized_notices.append(
                {
                    "id": n["id"],
                    "stage": n["stage"],
                    "started_at": n["started_at"],
                    "contained_at": n["contained_at"],
                    "resolved_at": n["resolved_at"],
                    "data_exposure_claimed": bool(n["data_exposure_approved"]),
                    "data_loss_status": loss_status,
                }
            )

        return jsonify(
            {
                "served_by": service_role,
                "active_api": state_rows.get("active_api", "api-main"),
                "shield_enabled": state_rows.get("shield_enabled", "true") == "true",
                "public_notice_stage": state_rows.get("public_notice_stage", "normal"),
                "public_notice_message_en": state_rows.get("public_notice_message_en", ""),
                "public_notice_message_hi": state_rows.get("public_notice_message_hi", ""),
                "warnings_verified": state_rows.get("warnings_verified", "true") == "true",
                "degraded_mode": state_rows.get("degraded_mode", "false") == "true",
                "last_sync_at": state_rows.get("last_sync_at", ""),
                "server_time": utc_now(),
                "age_minutes": _age_minutes(state_rows.get("last_sync_at", "")),
                "services_working": {
                    "weather_forecast": True,
                    "signed_warnings": state_rows.get("warnings_verified", "true") == "true",
                    "help_bot": True,
                    "radar_imagery": True,
                },
                "notices": sanitized_notices,
            }
        )

    @app.route("/api/subscribe", methods=["POST"])
    def subscribe():
        if _is_isolated():
            return jsonify({"error": "Service isolated"}), 503
        data = request.get_json(silent=True) or {}
        try:
            resp = requests.post(
                f"{Settings.DATA_SERVICE_URL}/subscribe", json=data, timeout=5
            )
            return jsonify(resp.json()), resp.status_code
        except Exception as exc:
            return jsonify({"error": f"Subscription service unavailable: {exc}"}), 503

    @app.route("/api/bot", methods=["POST"])
    def help_bot():
        """
        Deterministic, grounded Help Bot (Hindi/English).
        Answers ONLY from verified stored data in PUBLIC_DB_PATH.
        Explicitly states when data is old (>6h) or unknown. Works without AI.
        """
        if _is_isolated():
            return jsonify({"error": "Service isolated"}), 503

        data = request.get_json(silent=True) or {}
        query = (data.get("query") or "").strip()
        lang = (data.get("lang") or "").strip().lower()
        if not query or len(query) > 300:
            return jsonify({"error": "Query must be 1 to 300 characters"}), 400

        if lang not in {"en", "hi"}:
            has_devanagari = any("\u0900" <= ch <= "\u097F" for ch in query)
            lang = "hi" if has_devanagari else "en"

        q_lower = query.lower()

        with get_public_db() as conn:
            weather_rows = [
                dict(r) for r in conn.execute("SELECT * FROM weather_cache").fetchall()
            ]
            warning_rows = [
                dict(r)
                for r in conn.execute("SELECT * FROM warnings WHERE verified = 1 ORDER BY id DESC").fetchall()
            ]
            state_rows = {
                r["key"]: r["value"]
                for r in conn.execute("SELECT key, value FROM system_state").fetchall()
            }

        status_keywords = (
            "status", "incident", "down", "attack", "outage", "failover", "standby",
            "shield", "safe", "surakshit", "hamla", "band", "chalu",
            "स्थिति", "सेवा", "बंद", "हमला", "सुरक्षित",
        )
        warning_keywords = (
            "warning", "warnings", "alert", "alerts", "advisory", "chetaavani",
            "chetavani", "khatra", "चेतावनी", "अलर्ट",
        )
        freshness_keywords = (
            "last updated", "last update", "updated", "update", "kab update",
            "sync", "fresh", "purana", "latest", "अपडेट", "ताज़ा",
        )
        compare_keywords = (
            "hottest", "coldest", "sabse garam", "sabse thanda", "compare",
            "all cities", "sab shahar", "cleanest", "best aqi", "worst aqi",
            "सबसे गर्म", "सबसे ठंडा", "सभी शहर",
        )
        help_keywords = (
            "hello", "hi", "hey", "namaste", "help", "madad", "what can you do",
            "kya pooch", "नमस्ते", "मदद", "सहायता",
        )
        aqi_keywords = ("aqi", "air quality", "pollution", "hawa", "pradushan", "प्रदूषण", "वायु")
        forecast_keywords = ("forecast", "5 day", "five day", "next days", "kal", "agla", "पूर्वानुमान", "आगे")
        wind_hum_keywords = ("humidity", "wind", "rain", "precip", "uv", "nami", "baarish", "barish", "नमी", "बारिश")

        matched_city = None
        city_aliases = {
            "delhi": "New Delhi",
            "new delhi": "New Delhi",
            "dilli": "New Delhi",
            "दिल्ली": "New Delhi",
            "mumbai": "Mumbai",
            "bombay": "Mumbai",
            "मुंबई": "Mumbai",
            "bengaluru": "Bengaluru",
            "bangalore": "Bengaluru",
            "बेंगलुरु": "Bengaluru",
            "chennai": "Chennai",
            "madras": "Chennai",
            "चेन्नई": "Chennai",
            "kolkata": "Kolkata",
            "calcutta": "Kolkata",
            "कोलकाता": "Kolkata",
            "hyderabad": "Hyderabad",
            "हैदराबाद": "Hyderabad",
            "jaipur": "Jaipur",
            "जयपुर": "Jaipur",
            "lucknow": "Lucknow",
            "लखनऊ": "Lucknow",
            "ahmedabad": "Ahmedabad",
            "अहमदाबाद": "Ahmedabad",
            "pune": "Pune",
            "पुणे": "Pune",
            "guwahati": "Guwahati",
            "गुवाहाटी": "Guwahati",
            "thiruvananthapuram": "Thiruvananthapuram",
            "trivandrum": "Thiruvananthapuram",
            "तिरुवनंतपुरम": "Thiruvananthapuram",
        }
        for alias, canonical in city_aliases.items():
            if alias in q_lower:
                matched_city = canonical
                break

        grounded_facts = []
        stale_notice = False
        intent = "unknown"
        last_sync = state_rows.get("last_sync_at", "")
        active_api = state_rows.get("active_api", "api-main")
        warnings_verified = state_rows.get("warnings_verified", "true") == "true"
        fact_updated_at = last_sync
        fact_source = "MausamShield Verified Cache"

        if matched_city:
            intent = "city_weather"
            city_data = next((w for w in weather_rows if w["city"] == matched_city), None)
            city_warnings = [w for w in warning_rows if w["city"] == matched_city]
            if city_data:
                age_h = _age_hours(city_data["updated_at"])
                stale_notice = age_h > 6.0
                fact_updated_at = city_data["updated_at"]
                fact_source = city_data["source"]
                age_txt = _human_age(city_data["updated_at"], lang)
                aqi_val = city_data.get("aqi", 75)
                uv_val = city_data.get("uv_index", 5.0)
                precip_val = city_data.get("precip_mm", 0.0)
                forecast = json.loads(city_data.get("forecast_json") or "[]")

                if any(k in q_lower for k in forecast_keywords) and forecast:
                    intent = "city_forecast"
                    f_parts = [f"{f['day']}: {f['min_c']}–{f['max_c']}°C" for f in forecast[:5]]
                    if lang == "hi":
                        ans = f"{city_data['city']} का 5-दिवसीय पूर्वानुमान: " + " | ".join(f_parts) + f"। अपडेट: {age_txt} ({city_data['updated_at']})।"
                    else:
                        ans = f"{city_data['city']} 5-day forecast: " + " | ".join(f_parts) + f". Updated {age_txt} ({city_data['updated_at']})."
                elif any(k in q_lower for k in aqi_keywords):
                    intent = "city_aqi"
                    cat = "Good" if aqi_val <= 50 else "Satisfactory" if aqi_val <= 100 else "Moderate" if aqi_val <= 200 else "Poor"
                    if lang == "hi":
                        ans = f"{city_data['city']} में AQI {aqi_val} ({cat}) है। तापमान {city_data['temp_c']}°C, हवा {city_data['wind_kph']} किमी/घंटा, UV {uv_val}। अपडेट: {age_txt}।"
                    else:
                        ans = f"{city_data['city']} AQI is {aqi_val} ({cat}). Temp {city_data['temp_c']}°C, Wind {city_data['wind_kph']} km/h, UV {uv_val}. Updated {age_txt} ({city_data['updated_at']})."
                elif any(k in q_lower for k in wind_hum_keywords):
                    intent = "city_details"
                    if lang == "hi":
                        ans = f"{city_data['city']}: नमी {city_data['humidity']}%, हवा {city_data['wind_kph']} किमी/घंटा, बारिश {precip_val} मिमी, UV {uv_val}। अपडेट: {age_txt}।"
                    else:
                        ans = f"{city_data['city']}: Humidity {city_data['humidity']}%, Wind {city_data['wind_kph']} km/h, Precipitation {precip_val} mm, UV index {uv_val}. Updated {age_txt} ({city_data['updated_at']})."
                else:
                    if lang == "hi":
                        ans = (
                            f"{city_data['city']} ({city_data['state']}): तापमान {city_data['temp_c']}°C "
                            f"(अनुभव {city_data['feels_like_c']}°C), मौसम: {city_data['condition_hi']}, "
                            f"नमी: {city_data['humidity']}%, हवा: {city_data['wind_kph']} किमी/घंटा, AQI: {aqi_val}। "
                            f"स्रोत: {city_data['source']} (अपडेट: {age_txt} / {city_data['updated_at']})।"
                        )
                    else:
                        ans = (
                            f"{city_data['city']} ({city_data['state']}): {city_data['temp_c']}°C "
                            f"(feels like {city_data['feels_like_c']}°C), {city_data['condition_en']}, "
                            f"Humidity {city_data['humidity']}%, Wind {city_data['wind_kph']} km/h, AQI {aqi_val}. "
                            f"Source: {city_data['source']} (Updated {age_txt} / {city_data['updated_at']})."
                        )
                if city_warnings:
                    w0 = city_warnings[0]
                    if lang == "hi":
                        ans += f" सक्रिय चेतावनी ({w0['severity'].upper()}): {w0['title_hi']} - {w0['body_hi']}"
                    else:
                        ans += f" Active warning ({w0['severity'].upper()}): {w0['title_en']} - {w0['body_en']}"
                if stale_notice:
                    ans += (
                        " ध्यान दें: यह डेटा 6 घंटे से अधिक पुराना है।"
                        if lang == "hi"
                        else " Note: This cached data is more than 6 hours old."
                    )
                grounded_facts.append(ans)
            else:
                ans = (
                    "इस शहर का सत्यापित डेटा उपलब्ध नहीं है।"
                    if lang == "hi"
                    else "Verified weather data for that city is not available."
                )
                grounded_facts.append(ans)
        elif any(k in q_lower for k in freshness_keywords):
            intent = "last_updated"
            age_txt = _human_age(last_sync, lang)
            stale_notice = _age_hours(last_sync) > 6.0
            if lang == "hi":
                grounded_facts.append(
                    f"मौसम डेटा का अंतिम सत्यापित अपडेट {age_txt} ({last_sync}) हुआ था। "
                    f"अभी सेवा {active_api} सर्वर से चल रही है और कुल {len(weather_rows)} शहरों का डेटा सुरक्षित है।"
                )
            else:
                grounded_facts.append(
                    f"Weather data was last verified and synced {age_txt} ({last_sync}). "
                    f"Currently serving {len(weather_rows)} cities via {active_api} ({service_role})."
                )
        elif any(k in q_lower for k in warning_keywords):
            intent = "warnings_list"
            if warning_rows:
                top_items = warning_rows[:4]
                if lang == "hi":
                    summary = " | ".join(
                        f"{w['city']} ({w['severity'].upper()}): {w['title_hi']}" for w in top_items
                    )
                    grounded_facts.append(
                        f"{len(warning_rows)} Ed25519-सत्यापित सक्रिय चेतावनियाँ: {summary}। (अंतिम अपडेट: {_human_age(last_sync, lang)})"
                    )
                else:
                    summary = " | ".join(
                        f"{w['city']} ({w['severity'].upper()}): {w['title_en']}" for w in top_items
                    )
                    grounded_facts.append(
                        f"{len(warning_rows)} Ed25519-verified active warnings: {summary}. (Last synced {_human_age(last_sync, lang)})"
                    )
            else:
                grounded_facts.append(
                    "अभी कोई सक्रिय चेतावनी नहीं है।" if lang == "hi" else "There are no active warnings right now."
                )
        elif any(k in q_lower for k in compare_keywords) and weather_rows:
            intent = "compare_cities"
            hottest = max(weather_rows, key=lambda r: float(r["temp_c"]))
            coldest = min(weather_rows, key=lambda r: float(r["temp_c"]))
            cleanest = min(weather_rows, key=lambda r: int(r.get("aqi", 999)))
            if lang == "hi":
                grounded_facts.append(
                    f"सभी {len(weather_rows)} सत्यापित शहरों में: सबसे गर्म {hottest['city']} ({hottest['temp_c']}°C), "
                    f"सबसे ठंडा {coldest['city']} ({coldest['temp_c']}°C), सबसे साफ हवा {cleanest['city']} (AQI {cleanest.get('aqi', 75)})।"
                )
            else:
                grounded_facts.append(
                    f"Across {len(weather_rows)} verified cities: Hottest is {hottest['city']} ({hottest['temp_c']}°C), "
                    f"Coldest is {coldest['city']} ({coldest['temp_c']}°C), Best AQI is {cleanest['city']} (AQI {cleanest.get('aqi', 75)})."
                )
        elif any(k in q_lower for k in status_keywords):
            intent = "service_status"
            stage = state_rows.get("public_notice_stage", "normal")
            msg = (
                state_rows.get("public_notice_message_hi", "")
                if lang == "hi"
                else state_rows.get("public_notice_message_en", "")
            )
            shield_on = state_rows.get("shield_enabled", "true") == "true"
            if lang == "hi":
                v_txt = "चेतावनियाँ क्रिप्टोग्राफिक रूप से सत्यापित हैं।" if warnings_verified else "चेतावनियों का पुनः सत्यापन जारी है।"
                srv_txt = "स्टैंडबाय बैकअप सर्वर (api-standby) ट्रैफ़िक संभाल रहा है — सेवा चालू है।" if active_api == "api-standby" else "मुख्य सर्वर (api-main) सामान्य है।"
                sh_txt = "सुरक्षा शील्ड चालू है।" if shield_on else "सुरक्षा शील्ड अस्थायी रूप से बंद है।"
                grounded_facts.append(f"सेवा स्थिति ({stage}): {msg} {srv_txt} {sh_txt} {v_txt} (अपडेट: {_human_age(last_sync, lang)})")
            else:
                v_txt = "Warnings are cryptographically verified (Ed25519)." if warnings_verified else "Warnings are currently under re-verification."
                srv_txt = "Traffic is running smoothly on backup server (api-standby) with zero downtime." if active_api == "api-standby" else "Primary server (api-main) is healthy."
                sh_txt = "WAF Shield is ACTIVE." if shield_on else "WAF Shield is currently OFF."
                grounded_facts.append(f"Service status ({stage}): {msg} {srv_txt} {sh_txt} {v_txt} (Last synced {_human_age(last_sync, lang)}.)")
        elif any(k in q_lower for k in help_keywords):
            intent = "help"
            if lang == "hi":
                grounded_facts.append(
                    "नमस्ते! मैं MausamShield सत्यापित सहायता बॉट हूँ। आप पूछ सकते हैं: 'दिल्ली का मौसम', 'मुंबई AQI', 'सक्रिय चेतावनियाँ', 'अंतिम अपडेट कब हुआ', 'सबसे गर्म शहर', या 'सेवा स्थिति'।"
                )
            else:
                grounded_facts.append(
                    "Hello! I am the MausamShield Verified Help Bot. Ask me about: 'New Delhi weather', 'Mumbai warnings', 'Bengaluru AQI', '5-day forecast Jaipur', 'Last updated', 'Hottest city', or 'Service status'."
                )
        else:
            intent = "unknown"
            if lang == "hi":
                grounded_facts.append(
                    "मुझे इसकी जानकारी नहीं है। मैं केवल MausamShield के सत्यापित भारतीय शहरों (दिल्ली, मुंबई, बेंगलुरु, चेन्नई, कोलकाता, हैदराबाद, जयपुर, लखनऊ, अहमदाबाद, पुणे, गुवाहाटी, तिरुवनंतपुरम) के मौसम, AQI, चेतावनियों, अंतिम अपडेट और सेवा स्थिति के बारे में उत्तर दे सकता हूँ।"
                )
            else:
                grounded_facts.append(
                    "I do not have verified information on that. I can only answer from MausamShield's verified data for 12 Indian cities (New Delhi, Mumbai, Bengaluru, Chennai, Kolkata, Hyderabad, Jaipur, Lucknow, Ahmedabad, Pune, Guwahati, Thiruvananthapuram), active warnings, last updated time, and service status."
                )

        answer = " ".join(grounded_facts)
        ai_used = False

        if Settings.GEMINI_API_KEY and matched_city:
            try:
                gemini_url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={Settings.GEMINI_API_KEY}"
                prompt = (
                    f"Rephrase the following verified weather fact concisely in {'Hindi' if lang == 'hi' else 'English'}. "
                    f"Do NOT add any numbers, predictions, or facts not present in the text:\n{answer}"
                )
                resp = safe_outbound_post(
                    gemini_url,
                    json_body={"contents": [{"parts": [{"text": prompt}]}]},
                    timeout=4,
                )
                if resp.status_code == 200:
                    cand = (
                        resp.json()
                        .get("candidates", [{}])[0]
                        .get("content", {})
                        .get("parts", [{}])[0]
                        .get("text", "")
                        .strip()
                    )
                    if cand:
                        answer = cand
                        ai_used = True
            except Exception:
                pass

        return jsonify(
            {
                "answer": answer,
                "lang": lang,
                "intent": intent,
                "grounded": True,
                "stale_data": stale_notice,
                "ai_used": ai_used,
                "served_by": service_role,
                "active_api": active_api,
                "source": fact_source,
                "updated_at": fact_updated_at,
                "age_minutes": _age_minutes(fact_updated_at),
                "warnings_verified": warnings_verified,
            }
        )

    return app


app = create_app(os.environ.get("SERVICE_ROLE", "api-main"))

if __name__ == "__main__":
    import time as _time
    while not Settings.PUBLIC_DB_PATH.exists():
        if Settings.MAUSAM_ENV == "local":
            init_db()
            break
        _time.sleep(0.5)
    port = int(os.environ.get("PORT", 5002))
    app.run(host=Settings.MAUSAM_BIND_HOST, port=port, threaded=True)
