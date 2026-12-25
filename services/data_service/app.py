"""Private Data Service: Open-Meteo sync, signed warnings, integrity verification, one-way public copy."""

import json
import os
import threading
import time
import xml.etree.ElementTree as ET
from flask import Flask, jsonify, request

from services.common.config import Settings
from services.common.crypto import (
    decrypt_sensitive,
    encrypt_sensitive,
    hash_lookup,
    sign_payload,
    verify_payload_signature,
)
from services.common.db import (
    ensure_radar_files,
    get_private_db,
    init_db,
    sync_public_db,
    utc_now,
)
from services.common.models import set_state
from services.common.security import record_event, safe_outbound_get, send_telegram_alert

app = Flask(__name__)

WMO_CODE_MAP = {
    0: ("Clear Sky", "साफ आसमान"),
    1: ("Mainly Clear", "मुख्यतः साफ"),
    2: ("Partly Cloudy", "आंशिक बादल"),
    3: ("Overcast", "घने बादल"),
    45: ("Fog", "कोहरा"),
    48: ("Depositing Rime Fog", "घना कोहरा"),
    51: ("Light Drizzle", "हल्की बूंदाबांदी"),
    61: ("Light Rain", "हल्की बारिश"),
    63: ("Moderate Rain", "मध्यम बारिश"),
    65: ("Heavy Rain", "भारी बारिश"),
    80: ("Rain Showers", "बारिश की बौछारें"),
    95: ("Thunderstorm", "आंधी और बिजली"),
}


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "data-service", "time": utc_now()})


@app.route("/sync-weather", methods=["POST"])
def sync_weather():
    """Fetch live weather from Open-Meteo (allowlisted) with safe fallback to verified cache."""
    now = utc_now()
    updated = []
    errors = []

    with get_private_db() as conn:
        cities = conn.execute(
            "SELECT city, lat, lon, temp_c, humidity, wind_kph, aqi, uv_index, precip_mm, condition_en, condition_hi FROM weather_cache WHERE quarantined = 0"
        ).fetchall()

    for row in cities:
        city = row["city"]
        try:
            resp = safe_outbound_get(
                "https://api.open-meteo.com/v1/forecast",
                params={
                    "latitude": row["lat"],
                    "longitude": row["lon"],
                    "current": "temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,wind_speed_10m,weather_code",
                    "daily": "temperature_2m_max,temperature_2m_min,weather_code,uv_index_max",
                    "forecast_days": 5,
                    "timezone": "Asia/Kolkata",
                },
                timeout=4,
            )
            if resp.status_code != 200:
                errors.append(f"{city}: HTTP {resp.status_code}")
                continue
            data = resp.json()
            curr = data.get("current", {})
            daily = data.get("daily", {})
            temp_c = float(curr.get("temperature_2m", row["temp_c"]))
            feels = float(curr.get("apparent_temperature", temp_c))
            hum = int(curr.get("relative_humidity_2m", row["humidity"]))
            wind = float(curr.get("wind_speed_10m", row["wind_kph"]))
            precip = float(curr.get("precipitation", row["precip_mm"]))
            uv_vals = daily.get("uv_index_max", [])
            uv_idx = float(uv_vals[0]) if uv_vals else float(row["uv_index"])
            wcode = int(curr.get("weather_code", 0))
            cond_en, cond_hi = WMO_CODE_MAP.get(wcode, (row["condition_en"], row["condition_hi"]))

            forecast = []
            times = daily.get("time", [])
            mins = daily.get("temperature_2m_min", [])
            maxs = daily.get("temperature_2m_max", [])
            codes = daily.get("weather_code", [])
            for i in range(min(5, len(times))):
                c_en, c_hi = WMO_CODE_MAP.get(
                    int(codes[i]) if i < len(codes) else 0, (cond_en, cond_hi)
                )
                forecast.append(
                    {
                        "day": times[i],
                        "min_c": mins[i] if i < len(mins) else round(temp_c - 4, 1),
                        "max_c": maxs[i] if i < len(maxs) else round(temp_c + 4, 1),
                        "condition_en": c_en,
                        "condition_hi": c_hi,
                    }
                )

            payload = {
                "city": city,
                "temp_c": temp_c,
                "humidity": hum,
                "wind_kph": wind,
                "updated_at": now,
            }
            sig = sign_payload(payload)
            with get_private_db() as conn:
                conn.execute(
                    """
                    UPDATE weather_cache
                    SET temp_c = ?, feels_like_c = ?, humidity = ?, wind_kph = ?,
                        uv_index = ?, precip_mm = ?,
                        condition_en = ?, condition_hi = ?, forecast_json = ?,
                        source = 'Open-Meteo-Live-Ed25519', updated_at = ?, signature = ?, quarantined = 0
                    WHERE city = ?
                    """,
                    (
                        temp_c,
                        feels,
                        hum,
                        wind,
                        uv_idx,
                        precip,
                        cond_en,
                        cond_hi,
                        json.dumps(forecast),
                        now,
                        sig,
                        city,
                    ),
                )
            updated.append(city)
        except Exception as exc:
            errors.append(f"{city}: {exc}")

    set_state("last_sync_at", now, sync_public=False)
    sync_public_db()
    return jsonify({"updated": updated, "errors": errors, "synced_at": now})


@app.route("/sync-sachet", methods=["POST"])
def sync_sachet():
    """Fetch live NDMA SACHET CAP RSS advisories (allowlisted) and sign with Ed25519."""
    now = utc_now()
    added = 0
    try:
        resp = safe_outbound_get(
            "https://sachet.ndma.gov.in/cap_public_website/rss/rss_india.xml",
            timeout=5,
        )
        if resp.status_code == 200 and resp.text.strip():
            root = ET.fromstring(resp.text)
            items = root.findall(".//item")[:3]
            exp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))
            with get_private_db() as conn:
                for item in items:
                    title = (item.findtext("title") or "NDMA SACHET Advisory").strip()[:120]
                    desc = (item.findtext("description") or title).strip()[:280]
                    exists = conn.execute(
                        "SELECT id FROM warnings WHERE title_en = ? AND source = 'NDMA SACHET Live'",
                        (title,),
                    ).fetchone()
                    if exists:
                        continue
                    payload = {
                        "city": "India (Regional)",
                        "severity": "orange",
                        "title_en": title,
                        "source": "NDMA SACHET Live",
                        "issued_at": now,
                    }
                    sig = sign_payload(payload)
                    conn.execute(
                        """
                        INSERT INTO warnings
                        (city, severity, title_en, title_hi, body_en, body_hi, source,
                         issued_at, expires_at, signature, verified, quarantined, created_at)
                        VALUES (?, 'orange', ?, ?, ?, ?, 'NDMA SACHET Live', ?, ?, ?, 1, 0, ?)
                        """,
                        ("India (Regional)", title, title, desc, desc, now, exp, sig, now),
                    )
                    added += 1
            sync_public_db()
            return jsonify({"ok": True, "added": added, "synced_at": now})
    except Exception as exc:
        return jsonify({"ok": False, "added": 0, "fallback": "Using signed IMD seed advisories", "error": str(exc)})
    return jsonify({"ok": True, "added": added})


@app.route("/broadcast-warning", methods=["POST"])
def broadcast_warning():
    """Broadcast a verified warning to active Telegram subscribers."""
    data = request.get_json(silent=True) or {}
    city = (data.get("city") or "").strip()
    message = (data.get("message") or "").strip()
    if not message:
        return jsonify({"error": "Missing message"}), 400
    with get_private_db() as conn:
        if city:
            subs = conn.execute(
                "SELECT contact_enc FROM subscribers WHERE active = 1 AND LOWER(city) = LOWER(?)",
                (city,),
            ).fetchall()
        else:
            subs = conn.execute("SELECT contact_enc FROM subscribers WHERE active = 1").fetchall()
    sent = []
    for s in subs:
        cid = decrypt_sensitive(s["contact_enc"])
        if cid:
            sent.append(send_telegram_alert(message, chat_id=cid))
    return jsonify({"broadcast_count": len(sent)})


@app.route("/verify-integrity", methods=["POST"])
def verify_integrity():
    """Verify cryptographic signatures on weather_cache and warnings; quarantine tampered rows."""
    tampered_weather = []
    tampered_warnings = []

    with get_private_db() as conn:
        w_rows = conn.execute(
            "SELECT city, temp_c, humidity, wind_kph, updated_at, signature, quarantined FROM weather_cache"
        ).fetchall()
        for r in w_rows:
            if r["quarantined"] == 1:
                continue
            payload = {
                "city": r["city"],
                "temp_c": r["temp_c"],
                "humidity": r["humidity"],
                "wind_kph": r["wind_kph"],
                "updated_at": r["updated_at"],
            }
            if not verify_payload_signature(payload, r["signature"]):
                conn.execute(
                    "UPDATE weather_cache SET quarantined = 1 WHERE city = ?",
                    (r["city"],),
                )
                tampered_weather.append(r["city"])

        warn_rows = conn.execute(
            "SELECT id, city, severity, title_en, source, issued_at, signature, quarantined FROM warnings"
        ).fetchall()
        for r in warn_rows:
            if r["quarantined"] == 1:
                continue
            payload = {
                "city": r["city"],
                "severity": r["severity"],
                "title_en": r["title_en"],
                "source": r["source"],
                "issued_at": r["issued_at"],
            }
            if not verify_payload_signature(payload, r["signature"]):
                conn.execute(
                    "UPDATE warnings SET quarantined = 1, verified = 0 WHERE id = ?",
                    (r["id"],),
                )
                tampered_warnings.append(r["id"])

    if tampered_weather or tampered_warnings:
        set_state("warnings_verified", "false", sync_public=False)
        record_event(
            "data_tampering",
            "critical",
            target="private_db",
            details={
                "tampered_weather": tampered_weather,
                "tampered_warnings": tampered_warnings,
            },
        )
    sync_public_db()
    return jsonify(
        {
            "ok": not (tampered_weather or tampered_warnings),
            "tampered_weather": tampered_weather,
            "tampered_warnings": tampered_warnings,
        }
    )


@app.route("/subscribe", methods=["POST"])
def subscribe():
    """Store encrypted subscriber contact for Telegram/alert notifications."""
    data = request.get_json(silent=True) or {}
    channel = (data.get("channel") or "telegram").strip().lower()
    contact = (data.get("contact") or "").strip()
    city = (data.get("city") or "New Delhi").strip()
    lang = (data.get("lang") or "en").strip().lower()

    if channel not in {"telegram", "web"}:
        return jsonify({"error": "Invalid channel"}), 400
    if not contact or len(contact) < 3 or len(contact) > 64:
        return jsonify({"error": "Invalid contact identifier"}), 400
    if lang not in {"en", "hi"}:
        lang = "en"

    c_hash = hash_lookup(contact)
    c_enc = encrypt_sensitive(contact)
    with get_private_db() as conn:
        existing = conn.execute(
            "SELECT id FROM subscribers WHERE contact_hash = ? AND city = ?",
            (c_hash, city),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE subscribers SET lang = ?, active = 1 WHERE id = ?",
                (lang, existing["id"]),
            )
            sub_id = existing["id"]
        else:
            cur = conn.execute(
                """
                INSERT INTO subscribers (channel, contact_enc, contact_hash, city, lang, active, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                """,
                (channel, c_enc, c_hash, city, lang, utc_now()),
            )
            sub_id = cur.lastrowid

    return jsonify({"subscribed": True, "id": sub_id, "city": city, "lang": lang})


@app.route("/sync-public", methods=["POST"])
def force_sync_public():
    ensure_radar_files()
    sync_public_db()
    return jsonify({"synced": True, "time": utc_now()})


def _background_sync_loop() -> None:
    while True:
        try:
            with app.test_client() as client:
                client.post("/sync-weather")
                client.post("/sync-sachet")
        except Exception:
            pass
        time.sleep(300)


if __name__ == "__main__":
    init_db()
    threading.Thread(target=_background_sync_loop, daemon=True).start()
    port = int(os.environ.get("PORT", 5001))
    app.run(host=Settings.MAUSAM_BIND_HOST, port=port, threaded=True)
