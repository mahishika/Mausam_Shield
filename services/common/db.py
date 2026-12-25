"""SQLite database schema, migrations, seed data, and one-way public copy sync."""

import json
import os
import shutil
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from services.common.config import Settings, ensure_runtime_dirs
from services.common.crypto import (
    encrypt_sensitive,
    get_public_key_fingerprint,
    get_public_key_hex,
    hash_password,
    sha256_file,
    sign_payload,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    totp_secret_enc TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    must_reset_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    csrf_token TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS warnings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    city TEXT NOT NULL,
    severity TEXT NOT NULL,
    title_en TEXT NOT NULL,
    title_hi TEXT NOT NULL,
    body_en TEXT NOT NULL,
    body_hi TEXT NOT NULL,
    source TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    signature TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 1,
    quarantined INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS weather_cache (
    city TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    lat REAL NOT NULL,
    lon REAL NOT NULL,
    temp_c REAL NOT NULL,
    feels_like_c REAL NOT NULL,
    humidity INTEGER NOT NULL,
    wind_kph REAL NOT NULL,
    aqi INTEGER NOT NULL DEFAULT 75,
    uv_index REAL NOT NULL DEFAULT 5.0,
    precip_mm REAL NOT NULL DEFAULT 0.0,
    condition_en TEXT NOT NULL,
    condition_hi TEXT NOT NULL,
    forecast_json TEXT NOT NULL,
    source TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    signature TEXT NOT NULL,
    quarantined INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT NOT NULL DEFAULT '127.0.0.1',
    target TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    shield_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    status TEXT NOT NULL,
    public_stage TEXT NOT NULL DEFAULT 'started',
    root_cause_how TEXT NOT NULL DEFAULT 'Unknown - under investigation',
    root_cause_where TEXT NOT NULL DEFAULT 'Unknown',
    root_cause_why TEXT NOT NULL DEFAULT 'Unknown',
    is_unknown_cause INTEGER NOT NULL DEFAULT 0,
    proposed_fix_id TEXT NOT NULL DEFAULT '',
    fix_approved INTEGER NOT NULL DEFAULT 0,
    fix_applied INTEGER NOT NULL DEFAULT 0,
    data_exposure_approved INTEGER NOT NULL DEFAULT 0,
    data_lost_rows INTEGER NOT NULL DEFAULT -1,
    recovery_time_ms INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    contained_at TEXT NOT NULL DEFAULT '',
    resolved_at TEXT NOT NULL DEFAULT '',
    evidence_path TEXT NOT NULL DEFAULT '',
    cert_in_draft TEXT NOT NULL DEFAULT '',
    hindi_report TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    ip TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    blocked_at TEXT NOT NULL,
    expires_at REAL NOT NULL,
    permanent INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS subscribers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel TEXT NOT NULL,
    contact_enc TEXT NOT NULL,
    contact_hash TEXT NOT NULL,
    city TEXT NOT NULL,
    lang TEXT NOT NULL DEFAULT 'en',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_type TEXT NOT NULL,
    file_path TEXT NOT NULL,
    append_only_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    row_count INTEGER NOT NULL,
    verified INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_hashes (
    file_path TEXT PRIMARY KEY,
    expected_sha256 TEXT NOT NULL,
    last_checked_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ok'
);

CREATE TABLE IF NOT EXISTS fixes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    patch_name TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT '',
    rolled_back_at TEXT NOT NULL DEFAULT '',
    regression_passed INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY(incident_id) REFERENCES incidents(id)
);

CREATE TABLE IF NOT EXISTS system_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

PUBLIC_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS warnings (
    id INTEGER PRIMARY KEY,
    city TEXT NOT NULL,
    severity TEXT NOT NULL,
    title_en TEXT NOT NULL,
    title_hi TEXT NOT NULL,
    body_en TEXT NOT NULL,
    body_hi TEXT NOT NULL,
    source TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    signature TEXT NOT NULL,
    verified INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS weather_cache (
    city TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    lat REAL NOT NULL,
    lon REAL NOT NULL,
    temp_c REAL NOT NULL,
    feels_like_c REAL NOT NULL,
    humidity INTEGER NOT NULL,
    wind_kph REAL NOT NULL,
    aqi INTEGER NOT NULL DEFAULT 75,
    uv_index REAL NOT NULL DEFAULT 5.0,
    precip_mm REAL NOT NULL DEFAULT 0.0,
    condition_en TEXT NOT NULL,
    condition_hi TEXT NOT NULL,
    forecast_json TEXT NOT NULL,
    source TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    signature TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public_notices (
    id INTEGER PRIMARY KEY,
    stage TEXT NOT NULL,
    title TEXT NOT NULL,
    started_at TEXT NOT NULL,
    contained_at TEXT NOT NULL,
    resolved_at TEXT NOT NULL,
    data_exposure_approved INTEGER NOT NULL,
    data_lost_rows INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

SEED_CITIES = [
    ("New Delhi", "Delhi", 28.6139, 77.2090, 21.4, 20.8, 54, 11.2, 168, 4.2, 0.0, "Clear Sky with Light Haze", "हल्की धुंध के साथ साफ आसमान"),
    ("Mumbai", "Maharashtra", 19.0760, 72.8777, 29.2, 31.0, 68, 16.5, 92, 6.8, 0.4, "Humid Coastal Breeze", "तटीय हवा के साथ उमस भरा मौसम"),
    ("Bengaluru", "Karnataka", 12.9716, 77.5946, 24.1, 24.0, 58, 13.0, 54, 6.1, 0.0, "Partly Cloudy", "आंशिक रूप से बादल छाए रहेंगे"),
    ("Chennai", "Tamil Nadu", 13.0827, 80.2707, 28.7, 31.2, 74, 18.4, 68, 7.2, 2.1, "Scattered Clouds", "छिटपुट बादल"),
    ("Kolkata", "West Bengal", 22.5726, 88.3639, 25.6, 26.4, 66, 9.8, 118, 5.4, 0.0, "Mild Mist", "हल्का कोहरा"),
    ("Hyderabad", "Telangana", 17.3850, 78.4867, 26.3, 26.1, 49, 12.1, 76, 6.5, 0.0, "Mostly Sunny", "मुख्यतः धूप"),
    ("Jaipur", "Rajasthan", 26.9124, 75.7873, 22.0, 21.5, 41, 10.4, 112, 5.8, 0.0, "Dry and Clear", "शुष्क और साफ मौसम"),
    ("Lucknow", "Uttar Pradesh", 26.8467, 80.9462, 20.5, 19.9, 61, 8.7, 142, 4.5, 0.0, "Morning Fog Clearing", "सुबह का कोहरा छंट रहा है"),
    ("Ahmedabad", "Gujarat", 23.0225, 72.5714, 27.8, 28.1, 38, 12.6, 104, 6.9, 0.0, "Sunny & Warm", "धूप और गर्म मौसम"),
    ("Pune", "Maharashtra", 18.5204, 73.8567, 25.2, 25.0, 52, 11.8, 64, 6.2, 0.0, "Pleasant & Clear", "सुहावना और साफ मौसम"),
    ("Guwahati", "Assam", 26.1445, 91.7362, 22.6, 22.9, 76, 7.4, 62, 4.8, 0.8, "River Valley Mist", "नदी घाटी में हल्का कोहरा"),
    ("Thiruvananthapuram", "Kerala", 8.5241, 76.9366, 29.5, 32.4, 79, 15.2, 42, 7.9, 1.5, "Tropical Passing Clouds", "उष्णकटिबंधीय बादल"),
]

SEED_WARNINGS = [
    (
        "New Delhi",
        "yellow",
        "Dense Fog Advisory",
        "घने कोहरे की चेतावनी",
        "Visibility may drop below 200m during early morning hours. Drive with fog lamps.",
        "सुबह के समय दृश्यता 200 मीटर से कम हो सकती है। फॉग लैंप का उपयोग करें।",
        "IMD Regional Meteorological Centre",
    ),
    (
        "Mumbai",
        "orange",
        "High Tide & Gusty Wind Alert",
        "उच्च ज्वार और तेज हवा की चेतावनी",
        "Coastal areas may experience 4.2m high tide and winds up to 45 km/h.",
        "तटीय क्षेत्रों में 4.2 मीटर ऊंची लहरें और 45 किमी/घंटा तक हवा चल सकती है।",
        "IMD Mumbai / SACHET",
    ),
    (
        "Chennai",
        "yellow",
        "Heavy Rain Watch",
        "भारी बारिश की संभावना",
        "Localized heavy showers expected over coastal Tamil Nadu over next 24 hours.",
        "अगले 24 घंटों में तटीय तमिलनाडु में भारी बारिश की संभावना है।",
        "IMD Chennai",
    ),
]


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _connect(db_path: Path, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        uri = f"file:{db_path.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False, timeout=10.0)
    else:
        conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
    conn.row_factory = sqlite3.Row
    if not readonly:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def get_private_db() -> Iterator[sqlite3.Connection]:
    conn = _connect(Settings.PRIVATE_DB_PATH, readonly=False)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


@contextmanager
def get_public_db() -> Iterator[sqlite3.Connection]:
    if not Settings.PUBLIC_DB_PATH.exists():
        init_db()
    conn = _connect(Settings.PUBLIC_DB_PATH, readonly=True)
    try:
        yield conn
    finally:
        conn.close()


def _make_forecast(base_temp: float, cond_en: str, cond_hi: str) -> list[dict]:
    days = ["Day 1", "Day 2", "Day 3", "Day 4", "Day 5"]
    out = []
    for i, d in enumerate(days):
        delta = (i % 3 - 1) * 1.2
        out.append(
            {
                "day": d,
                "min_c": round(base_temp - 5.5 + delta, 1),
                "max_c": round(base_temp + 4.2 + delta, 1),
                "condition_en": cond_en,
                "condition_hi": cond_hi,
            }
        )
    return out


def init_db() -> None:
    """Initialize private database, run migrations, seed Indian cities, and sync public copy."""
    ensure_runtime_dirs()
    now = utc_now()
    with get_private_db() as conn:
        conn.executescript(SCHEMA_SQL)
        cur = conn.execute("SELECT MAX(version) FROM schema_migrations")
        row = cur.fetchone()
        if not row or row[0] is None:
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (1, now),
            )

        # Seed admin user
        admin_exists = conn.execute(
            "SELECT id FROM users WHERE username = ?", (Settings.ADMIN_USERNAME,)
        ).fetchone()
        if not admin_exists:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, totp_secret_enc, created_at, updated_at)
                VALUES (?, ?, 'admin', ?, ?, ?)
                """,
                (
                    Settings.ADMIN_USERNAME,
                    hash_password(Settings.ADMIN_INITIAL_PASSWORD),
                    encrypt_sensitive(Settings.ADMIN_TOTP_SECRET),
                    now,
                    now,
                ),
            )

        # Safe idempotent migration v2 for existing DBs
        cols = {r[1] for r in conn.execute("PRAGMA table_info(weather_cache)").fetchall()}
        for col_def in (
            ("aqi", "INTEGER NOT NULL DEFAULT 75"),
            ("uv_index", "REAL NOT NULL DEFAULT 5.0"),
            ("precip_mm", "REAL NOT NULL DEFAULT 0.0"),
        ):
            if col_def[0] not in cols:
                conn.execute(f"ALTER TABLE weather_cache ADD COLUMN {col_def[0]} {col_def[1]}")

        # Seed Indian cities weather_cache
        for city, state, lat, lon, temp, feels, hum, wind, aqi, uv, precip, cond_en, cond_hi in SEED_CITIES:
            exists = conn.execute(
                "SELECT city FROM weather_cache WHERE city = ?", (city,)
            ).fetchone()
            if not exists:
                forecast = _make_forecast(temp, cond_en, cond_hi)
                payload = {
                    "city": city,
                    "temp_c": temp,
                    "humidity": hum,
                    "wind_kph": wind,
                    "updated_at": now,
                }
                sig = sign_payload(payload)
                conn.execute(
                    """
                    INSERT INTO weather_cache
                    (city, state, lat, lon, temp_c, feels_like_c, humidity, wind_kph,
                     aqi, uv_index, precip_mm, condition_en, condition_hi, forecast_json,
                     source, updated_at, signature, quarantined)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'IMD-Seed-Verified', ?, ?, 0)
                    """,
                    (
                        city,
                        state,
                        lat,
                        lon,
                        temp,
                        feels,
                        hum,
                        wind,
                        aqi,
                        uv,
                        precip,
                        cond_en,
                        cond_hi,
                        json.dumps(forecast),
                        now,
                        sig,
                    ),
                )

        # Seed signed warnings
        w_count = conn.execute("SELECT COUNT(*) FROM warnings").fetchone()[0]
        if w_count == 0:
            exp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))
            for city, sev, t_en, t_hi, b_en, b_hi, src in SEED_WARNINGS:
                payload = {
                    "city": city,
                    "severity": sev,
                    "title_en": t_en,
                    "source": src,
                    "issued_at": now,
                }
                sig = sign_payload(payload)
                conn.execute(
                    """
                    INSERT INTO warnings
                    (city, severity, title_en, title_hi, body_en, body_hi, source,
                     issued_at, expires_at, signature, verified, quarantined, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
                    """,
                    (city, sev, t_en, t_hi, b_en, b_hi, src, now, exp, sig, now),
                )

        # Seed system_state defaults
        defaults = {
            "shield_enabled": "true" if Settings.SHIELD_DEFAULT_ON else "false",
            "active_api": "api-main",
            "public_notice_stage": "normal",
            "public_notice_message_en": "All weather and warning services are operating normally.",
            "public_notice_message_hi": "सभी मौसम और चेतावनी सेवाएं सामान्य रूप से कार्य कर रही हैं।",
            "warnings_verified": "true",
            "degraded_mode": "false",
            "isolated_services": "[]",
            "key_version": "1",
            "ed25519_public_key": get_public_key_hex(),
            "ed25519_fingerprint": get_public_key_fingerprint(),
            "last_sync_at": now,
        }
        for k, v in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO system_state (key, value, updated_at) VALUES (?, ?, ?)",
                (k, v, now),
            )

    ensure_radar_files()
    sync_public_db()


def ensure_radar_files() -> None:
    """Create simulated radar/satellite SVG/JSON assets in private dir and one-way copy to public."""
    ensure_runtime_dirs()
    now = utc_now()
    radar_svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 240" role="img" aria-label="IMD Simulated Doppler Radar">
  <rect width="400" height="240" fill="#0F172A"/>
  <circle cx="200" cy="120" r="95" fill="none" stroke="#1E3A8A" stroke-width="1.5"/>
  <circle cx="200" cy="120" r="60" fill="none" stroke="#1E3A8A" stroke-width="1.5"/>
  <circle cx="200" cy="120" r="25" fill="none" stroke="#1E3A8A" stroke-width="1.5"/>
  <line x1="105" y1="120" x2="295" y2="120" stroke="#1E3A8A" stroke-width="1"/>
  <line x1="200" y1="25" x2="200" y2="215" stroke="#1E3A8A" stroke-width="1"/>
  <ellipse cx="170" cy="105" rx="28" ry="18" fill="#0284C7" fill-opacity="0.55"/>
  <ellipse cx="235" cy="140" rx="22" ry="14" fill="#D97706" fill-opacity="0.65"/>
  <circle cx="200" cy="120" r="4" fill="#F8FAFC"/>
  <text x="14" y="22" fill="#E2E8F0" font-family="monospace" font-size="11">MAUSAMSHIELD DOPPLER RADAR (SIMULATED)</text>
  <text x="14" y="228" fill="#94A3B8" font-family="monospace" font-size="10">VERIFIED SNAPSHOT: {now}</text>
</svg>"""
    sat_svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 240" role="img" aria-label="INSAT-3D Simulated Satellite">
  <rect width="400" height="240" fill="#0B192C"/>
  <path d="M150 40 L215 55 L245 105 L210 185 L180 195 L155 130 L135 85 Z" fill="#1E293B" stroke="#475569" stroke-width="1.5"/>
  <ellipse cx="175" cy="155" rx="40" ry="20" fill="#E2E8F0" fill-opacity="0.35"/>
  <ellipse cx="225" cy="95" rx="35" ry="16" fill="#CBD5E1" fill-opacity="0.3"/>
  <text x="14" y="22" fill="#E2E8F0" font-family="monospace" font-size="11">INSAT-3D IR CLOUD COVER (SIMULATED)</text>
  <text x="14" y="228" fill="#94A3B8" font-family="monospace" font-size="10">VERIFIED SNAPSHOT: {now}</text>
</svg>"""

    priv_radar = Settings.PRIVATE_RADAR_DIR / "radar_india.svg"
    priv_sat = Settings.PRIVATE_RADAR_DIR / "satellite_india.svg"
    if not priv_radar.exists():
        priv_radar.write_text(radar_svg, encoding="utf-8")
    if not priv_sat.exists():
        priv_sat.write_text(sat_svg, encoding="utf-8")

    # Record expected hashes in file_hashes if missing, and one-way copy to public
    with get_private_db() as conn:
        for src in (priv_radar, priv_sat):
            digest = sha256_file(src)
            existing = conn.execute(
                "SELECT expected_sha256 FROM file_hashes WHERE file_path = ?",
                (str(src),),
            ).fetchone()
            if not existing:
                conn.execute(
                    "INSERT INTO file_hashes (file_path, expected_sha256, last_checked_at, status) VALUES (?, ?, ?, 'ok')",
                    (str(src), digest, now),
                )
            pub_dest = Settings.PUBLIC_RADAR_DIR / src.name
            if not pub_dest.exists() or sha256_file(pub_dest) != digest:
                shutil.copy2(src, pub_dest)


_PUBLIC_SYNC_LOCK = threading.Lock()


def sync_public_db() -> None:
    """One-way atomic copy of verified, non-quarantined data to the read-only public SQLite DB."""
    ensure_runtime_dirs()
    with _PUBLIC_SYNC_LOCK:
        tmp_path = Settings.PUBLIC_DB_PATH.with_name(
            f"{Settings.PUBLIC_DB_PATH.stem}.{os.getpid()}.{threading.get_ident()}.db.tmp"
        )
        if tmp_path.exists():
            tmp_path.unlink()

        with get_private_db() as priv:
            weather_rows = priv.execute(
                """
                SELECT city, state, lat, lon, temp_c, feels_like_c, humidity, wind_kph,
                       aqi, uv_index, precip_mm, condition_en, condition_hi, forecast_json,
                       source, updated_at, signature
                FROM weather_cache WHERE quarantined = 0
                """
            ).fetchall()
            warning_rows = priv.execute(
                """
                SELECT id, city, severity, title_en, title_hi, body_en, body_hi,
                       source, issued_at, expires_at, signature, verified
                FROM warnings WHERE quarantined = 0
                """
            ).fetchall()
            state_rows = priv.execute(
                "SELECT key, value, updated_at FROM system_state"
            ).fetchall()
            incident_rows = priv.execute(
                """
                SELECT id, public_stage, title, started_at, contained_at, resolved_at,
                       data_exposure_approved, data_lost_rows
                FROM incidents ORDER BY id DESC LIMIT 10
                """
            ).fetchall()

        pub = sqlite3.connect(tmp_path, check_same_thread=False, timeout=10.0)
        try:
            pub.executescript(PUBLIC_SCHEMA_SQL)
            for r in weather_rows:
                pub.execute(
                    """
                    INSERT INTO weather_cache VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    tuple(r),
                )
            for r in warning_rows:
                pub.execute(
                    """
                    INSERT INTO warnings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    tuple(r),
                )
            for r in state_rows:
                pub.execute("INSERT INTO system_state VALUES (?, ?, ?)", tuple(r))
            for r in incident_rows:
                pub.execute(
                    "INSERT INTO public_notices VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    tuple(r),
                )
            pub.commit()
        finally:
            pub.close()

        os.replace(tmp_path, Settings.PUBLIC_DB_PATH)
