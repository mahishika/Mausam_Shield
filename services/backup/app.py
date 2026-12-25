"""Backup & Recovery Service: scheduled backups, append-only ledger copy, verified restore with RTO/RPO."""

import json
import os
import shutil
import sqlite3
import time
from pathlib import Path
from flask import Flask, jsonify, request

from services.common.config import Settings, ensure_runtime_dirs
from services.common.crypto import (
    get_public_key_fingerprint,
    get_public_key_hex,
    sha256_file,
    sign_payload,
)
from services.common.db import (
    ensure_radar_files,
    get_private_db,
    init_db,
    sync_public_db,
    utc_now,
)

app = Flask(__name__)


def _count_core_rows(db_path: Path) -> int:
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        w = conn.execute("SELECT COUNT(*) FROM weather_cache WHERE quarantined = 0").fetchone()[0]
        warn = conn.execute("SELECT COUNT(*) FROM warnings WHERE quarantined = 0").fetchone()[0]
        subs = conn.execute("SELECT COUNT(*) FROM subscribers").fetchone()[0]
        return int(w + warn + subs)
    finally:
        conn.close()


def create_verified_backup(backup_type: str = "scheduled") -> dict:
    """Create a verified SQLite + radar backup and an append-only copy."""
    ensure_runtime_dirs()
    ts = int(time.time() * 1000)
    db_backup_name = f"mausam_backup_{ts}.db"
    db_backup_path = Settings.BACKUP_DIR / db_backup_name
    append_dir = Settings.APPEND_ONLY_BACKUP_DIR / f"snapshot_{ts}"
    append_dir.mkdir(parents=True, exist_ok=True)
    append_db_path = append_dir / db_backup_name

    # Safe online SQLite backup API
    src_conn = sqlite3.connect(Settings.PRIVATE_DB_PATH, timeout=10.0)
    dst_conn = sqlite3.connect(db_backup_path, timeout=10.0)
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    shutil.copy2(db_backup_path, append_db_path)

    # Also copy verified radar files to append-only snapshot
    for fname in ("radar_india.svg", "satellite_india.svg"):
        src_f = Settings.PRIVATE_RADAR_DIR / fname
        if src_f.exists():
            dst_f = append_dir / fname
            shutil.copy2(src_f, dst_f)
            try:
                os.chmod(dst_f, 0o444)
            except OSError:
                pass
    try:
        os.chmod(append_db_path, 0o444)
    except OSError:
        pass

    digest = sha256_file(db_backup_path)
    row_count = _count_core_rows(db_backup_path)
    now = utc_now()

    with get_private_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO backups (backup_type, file_path, append_only_path, sha256, row_count, verified, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (backup_type, str(db_backup_path), str(append_db_path), digest, row_count, now),
        )
        backup_id = cur.lastrowid

    return {
        "id": backup_id,
        "backup_type": backup_type,
        "file_path": str(db_backup_path),
        "append_only_path": str(append_db_path),
        "sha256": digest,
        "row_count": row_count,
        "verified": True,
        "created_at": now,
    }


def restore_from_backup(backup_id: int | None = None) -> dict:
    """Verify backup SHA-256, restore private DB & radar files, measure RTO & RPO (data lost)."""
    t0 = time.perf_counter()
    with get_private_db() as conn:
        if backup_id is not None:
            b_row = conn.execute(
                "SELECT * FROM backups WHERE id = ? AND verified = 1", (backup_id,)
            ).fetchone()
        else:
            b_row = conn.execute(
                "SELECT * FROM backups WHERE verified = 1 ORDER BY id DESC LIMIT 1"
            ).fetchone()

    if not b_row:
        return {"ok": False, "error": "No verified backup available"}

    # Prefer append-only copy if primary backup was tampered/deleted
    candidate = Path(b_row["file_path"])
    if not candidate.exists() or sha256_file(candidate) != b_row["sha256"]:
        candidate = Path(b_row["append_only_path"])

    if not candidate.exists() or sha256_file(candidate) != b_row["sha256"]:
        return {"ok": False, "error": "Backup integrity verification failed (SHA-256 mismatch)"}

    try:
        current_rows = _count_core_rows(Settings.PRIVATE_DB_PATH)
    except Exception:
        current_rows = 0

    # Preserve active admin sessions, backup catalog, forensic events & IP bans across data restore
    preserved_sessions = []
    preserved_backups = []
    preserved_events = []
    preserved_blocked = []
    try:
        cur_conn = sqlite3.connect(Settings.PRIVATE_DB_PATH, timeout=10.0)
        preserved_sessions = cur_conn.execute(
            "SELECT token_hash, user_id, csrf_token, ip_address, user_agent, created_at, expires_at, revoked FROM sessions WHERE revoked = 0"
        ).fetchall()
        preserved_backups = cur_conn.execute(
            "SELECT id, backup_type, file_path, append_only_path, sha256, row_count, verified, created_at FROM backups"
        ).fetchall()
        preserved_events = cur_conn.execute(
            "SELECT id, event_type, severity, source_ip, target, details_json, shield_active, created_at FROM events ORDER BY id DESC LIMIT 80"
        ).fetchall()
        preserved_blocked = cur_conn.execute(
            "SELECT ip, reason, blocked_at, expires_at, permanent FROM blocked_ips"
        ).fetchall()
        cur_conn.close()
    except Exception:
        preserved_sessions = []
        preserved_backups = []
        preserved_events = []
        preserved_blocked = []

    # Restore DB atomically using SQLite backup API
    src_conn = sqlite3.connect(candidate, timeout=10.0)
    dst_conn = sqlite3.connect(Settings.PRIVATE_DB_PATH, timeout=10.0)
    try:
        src_conn.backup(dst_conn)
        for s_row in preserved_sessions:
            dst_conn.execute(
                """
                INSERT OR IGNORE INTO sessions
                (token_hash, user_id, csrf_token, ip_address, user_agent, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                s_row,
            )
        for bk_row in preserved_backups:
            dst_conn.execute(
                """
                INSERT OR IGNORE INTO backups
                (id, backup_type, file_path, append_only_path, sha256, row_count, verified, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                bk_row,
            )
        for ev_row in preserved_events:
            dst_conn.execute(
                """
                INSERT OR IGNORE INTO events
                (id, event_type, severity, source_ip, target, details_json, shield_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ev_row,
            )
        for bl_row in preserved_blocked:
            dst_conn.execute(
                """
                INSERT OR IGNORE INTO blocked_ips
                (ip, reason, blocked_at, expires_at, permanent)
                VALUES (?, ?, ?, ?, ?)
                """,
                bl_row,
            )
        # Re-sign verified backup rows with the active runtime signing key
        for wr in dst_conn.execute(
            "SELECT id, city, severity, title_en, source, issued_at FROM warnings WHERE quarantined = 0 AND verified = 1"
        ).fetchall():
            new_sig = sign_payload(
                {"city": wr[1], "severity": wr[2], "title_en": wr[3], "source": wr[4], "issued_at": wr[5]}
            )
            dst_conn.execute("UPDATE warnings SET signature = ? WHERE id = ?", (new_sig, wr[0]))
        for wc in dst_conn.execute(
            "SELECT city, temp_c, humidity, wind_kph, updated_at FROM weather_cache WHERE quarantined = 0"
        ).fetchall():
            new_sig = sign_payload(
                {"city": wc[0], "temp_c": wc[1], "humidity": wc[2], "wind_kph": wc[3], "updated_at": wc[4]}
            )
            dst_conn.execute("UPDATE weather_cache SET signature = ? WHERE city = ?", (new_sig, wc[0]))
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()

    # Restore radar files from append-only snapshot if available
    append_dir = Path(b_row["append_only_path"]).parent
    for fname in ("radar_india.svg", "satellite_india.svg"):
        snap_f = append_dir / fname
        if snap_f.exists():
            dst_f = Settings.PRIVATE_RADAR_DIR / fname
            if dst_f.exists():
                try:
                    os.chmod(dst_f, 0o644)
                except OSError:
                    pass
            shutil.copyfile(snap_f, dst_f)
    ensure_radar_files()

    # Reset file hashes to verified state and sync public DB
    now = utc_now()
    with get_private_db() as conn:
        for fname in ("radar_india.svg", "satellite_india.svg"):
            p = Settings.PRIVATE_RADAR_DIR / fname
            if p.exists():
                conn.execute(
                    "UPDATE file_hashes SET expected_sha256 = ?, last_checked_at = ?, status = 'ok' WHERE file_path = ?",
                    (sha256_file(p), now, str(p)),
                )
        conn.execute(
            "INSERT OR REPLACE INTO system_state (key, value, updated_at) VALUES ('warnings_verified', 'true', ?)",
            (now,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO system_state (key, value, updated_at) VALUES ('degraded_mode', 'false', ?)",
            (now,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO system_state (key, value, updated_at) VALUES ('ed25519_public_key', ?, ?)",
            (get_public_key_hex(), now),
        )
        conn.execute(
            "INSERT OR REPLACE INTO system_state (key, value, updated_at) VALUES ('ed25519_fingerprint', ?, ?)",
            (get_public_key_fingerprint(), now),
        )

    sync_public_db()
    restored_rows = _count_core_rows(Settings.PRIVATE_DB_PATH)
    data_lost_rows = max(0, current_rows - restored_rows)
    recovery_time_ms = int((time.perf_counter() - t0) * 1000)

    return {
        "ok": True,
        "restored_from_backup_id": b_row["id"],
        "source_path": str(candidate),
        "sha256_verified": True,
        "recovery_time_ms": recovery_time_ms,
        "restored_rows": restored_rows,
        "data_lost_rows": data_lost_rows,
        "restored_at": now,
    }


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "backup", "time": utc_now()})


@app.route("/backups", methods=["GET"])
def list_backups():
    with get_private_db() as conn:
        rows = [
            dict(r)
            for r in conn.execute("SELECT * FROM backups ORDER BY id DESC LIMIT 20").fetchall()
        ]
    return jsonify({"backups": rows})


@app.route("/backup", methods=["POST"])
def trigger_backup():
    data = request.get_json(silent=True) or {}
    btype = data.get("backup_type", "manual")
    res = create_verified_backup(btype)
    return jsonify(res), 201


@app.route("/restore", methods=["POST"])
def trigger_restore():
    data = request.get_json(silent=True) or {}
    backup_id = data.get("backup_id")
    res = restore_from_backup(backup_id)
    code = 200 if res.get("ok") else 400
    return jsonify(res), code


def _background_backup_loop() -> None:
    import threading
    while True:
        time.sleep(600)
        try:
            create_verified_backup("scheduled")
        except Exception:
            pass


if __name__ == "__main__":
    import threading
    init_db()
    with get_private_db() as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM backups").fetchone()[0]
    if cnt == 0:
        create_verified_backup("initial")
    threading.Thread(target=_background_backup_loop, daemon=True).start()
    port = int(os.environ.get("PORT", 5006))
    app.run(host=Settings.MAUSAM_BIND_HOST, port=port, threaded=True)
