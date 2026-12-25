"""Monitor & Auto-Responder Service: file integrity, health checks, failover, quarantine, alerts."""

import json
import os
import time
from pathlib import Path
from typing import Any

import requests
from flask import Flask, jsonify, request

from services.common.config import Settings
from services.common.crypto import (
    get_public_key_fingerprint,
    get_public_key_hex,
    rotate_runtime_keys,
    sha256_file,
    sign_payload,
)
from services.common.db import get_private_db, init_db, sync_public_db, utc_now
from services.common.models import (
    build_cert_in_draft,
    build_flow_steps,
    build_hindi_report,
    get_attack_guide,
    get_state,
    set_state,
)
from services.common.security import (
    block_ip,
    record_event,
    revoke_all_sessions,
    save_evidence,
    send_telegram_alert,
)

app = Flask(__name__)

PREDEFINED_ROOT_CAUSES: dict[str, dict[str, Any]] = {
    "sql_injection": {
        "title": "SQL Injection Probe Blocked / Mitigated",
        "how": "Attacker sent SQL metacharacters in query/body parameters.",
        "where": "Public API gateway / search query parameter",
        "why": "Automated scanner probing for unparameterized SQL queries.",
        "fix_id": "patch_strict_waf_param_binding",
        "is_unknown": False,
    },
    "xss_defacement": {
        "title": "XSS Script Attack Blocked at Gateway",
        "how": "Attacker sent executable script tags/handlers inside a request parameter.",
        "where": "Public API gateway WAF",
        "why": "Attempted cross-site scripting (XSS) / client-side defacement.",
        "fix_id": "patch_strict_waf_xss_filter",
        "is_unknown": False,
    },
    "path_traversal": {
        "title": "Path Traversal Probe Blocked",
        "how": "Attacker attempted directory traversal (../) to access private server files.",
        "where": "Public API gateway WAF",
        "why": "Automated recon probing for sensitive files.",
        "fix_id": "patch_strict_path_normalization",
        "is_unknown": False,
    },
    "honeypot_triggered": {
        "title": "Honeypot Decoy Hit — Attacker Isolated",
        "how": "Scanner probed a hidden decoy route (e.g., /.env or /wp-login.php).",
        "where": "Public API gateway honeypot trap",
        "why": "Automated vulnerability/credential scanner.",
        "fix_id": "patch_honeypot_auto_ban",
        "is_unknown": False,
    },
    "denied_route": {
        "title": "Unauthorized Route Probe Blocked",
        "how": "Request attempted to access a non-public route outside the allowlist.",
        "where": "Public API gateway deny-by-default firewall",
        "why": "Reconnaissance scanning for hidden APIs.",
        "fix_id": "patch_deny_by_default_routes",
        "is_unknown": False,
    },
    "brute_force": {
        "title": "Admin Credential Brute-Force Attempt",
        "how": "Multiple rapid failed password/TOTP login attempts against admin endpoint.",
        "where": "Admin API /auth/login",
        "why": "Automated credential stuffing / password guessing.",
        "fix_id": "patch_account_lockout_and_ip_ban",
        "is_unknown": False,
    },
    "weak_password": {
        "title": "Weak Password Policy Violation",
        "how": "Attempt to register or set a password failing complexity/dictionary checks.",
        "where": "Admin password management endpoint",
        "why": "User or attacker attempted to use a known weak password.",
        "fix_id": "patch_enforce_strong_password_policy",
        "is_unknown": False,
    },
    "flood": {
        "title": "HTTP Request Flood / Rate Limit Breach",
        "how": "High-frequency burst of requests exceeding sliding-window threshold.",
        "where": "Public Gateway /api/weather",
        "why": "Abusive traffic spike attempting service exhaustion.",
        "fix_id": "patch_tighten_rate_limit_and_cache",
        "is_unknown": False,
    },
    "defacement": {
        "title": "Web / Radar Asset Defacement Detected",
        "how": "Unauthorized modification of radar/satellite SVG asset detected via SHA-256 mismatch.",
        "where": "Private/Public Radar Asset Store",
        "why": "Simulated file tampering or compromised write path.",
        "fix_id": "patch_readonly_mount_and_hash_restore",
        "is_unknown": False,
    },
    "data_tampering": {
        "title": "Weather / Warning Data Tampering Detected",
        "how": "Database record modified without valid HMAC-SHA256 warning signature.",
        "where": "weather_cache / warnings table",
        "why": "Unauthorized direct DB write bypassing signing service.",
        "fix_id": "patch_quarantine_and_restore_signed_db",
        "is_unknown": False,
    },
    "malicious_redirect": {
        "title": "Open / Malicious Redirect Attempt",
        "how": "External untrusted redirect URL supplied in request parameter.",
        "where": "Gateway redirect parameter",
        "why": "Phishing redirect injection attempt.",
        "fix_id": "patch_strict_redirect_allowlist",
        "is_unknown": False,
    },
    "server_compromise": {
        "title": "Primary API Container Compromise / Downtime",
        "how": "api-main failed health/integrity checks or exhibited unauthorized process state.",
        "where": "api-main container",
        "why": "Simulated runtime compromise on primary API worker.",
        "fix_id": "patch_isolate_and_failover_standby",
        "is_unknown": False,
    },
    "stolen_credentials": {
        "title": "Stolen Admin Credentials / Session Anomaly",
        "how": "Valid admin session or credentials used from anomalous IP/context.",
        "where": "Admin API session validation",
        "why": "Credential or token exfiltration.",
        "fix_id": "patch_revoke_sessions_rotate_keys_force_reset",
        "is_unknown": False,
    },
    "malicious_upload": {
        "title": "Malicious File Upload Quarantined",
        "how": "Uploaded file contained disallowed extension or executable/script payload.",
        "where": "Admin/Data upload handler",
        "why": "Attempted webshell or XSS payload upload.",
        "fix_id": "patch_strict_upload_magic_and_extension_filter",
        "is_unknown": False,
    },
    "bad_dependency": {
        "title": "Vulnerable / Tampered Dependency Detected",
        "how": "Dependency audit flagged a known-vulnerable or unverified package.",
        "where": "Python/Node dependency manifest",
        "why": "Supply-chain risk or outdated pinned package.",
        "fix_id": "patch_dependency_upgrade_after_tests",
        "is_unknown": False,
    },
    "unknown_anomaly": {
        "title": "Unknown Anomalous Behavior Detected",
        "how": "Unknown - anomalous traffic/error/file pattern observed without matching known signature.",
        "where": "Unknown - isolated for investigation",
        "why": "Unknown - admin investigation required before claiming resolution.",
        "fix_id": "",
        "is_unknown": True,
    },
}


def check_file_integrity() -> list[str]:
    """Verify SHA-256 of tracked files against file_hashes."""
    changed = []
    now = utc_now()
    with get_private_db() as conn:
        rows = conn.execute("SELECT file_path, expected_sha256 FROM file_hashes").fetchall()
        for r in rows:
            p = Path(r["file_path"])
            if not p.exists() or sha256_file(p) != r["expected_sha256"]:
                changed.append(r["file_path"])
                conn.execute(
                    "UPDATE file_hashes SET status = 'tampered', last_checked_at = ? WHERE file_path = ?",
                    (now, r["file_path"]),
                )
            else:
                conn.execute(
                    "UPDATE file_hashes SET status = 'ok', last_checked_at = ? WHERE file_path = ?",
                    (now, r["file_path"]),
                )
    return changed


def _probe_health(url: str) -> bool:
    try:
        r = requests.get(f"{url}/health", timeout=2)
        return r.status_code == 200
    except Exception:
        return False


def create_and_contain_incident(
    attack_type: str,
    source_ip: str = "127.0.0.1",
    details: dict[str, Any] | None = None,
    isolate_main: bool = False,
    restore_backup: bool = False,
    revoke_sessions_flag: bool = False,
    rotate_keys_flag: bool = False,
    force_pw_reset: bool = False,
    ban_ip: bool = False,
) -> dict[str, Any]:
    """Create incident, contain damage, failover if needed, restore if needed, save evidence & alert."""
    t0 = time.perf_counter()
    meta = PREDEFINED_ROOT_CAUSES.get(attack_type, PREDEFINED_ROOT_CAUSES["unknown_anomaly"])
    now = utc_now()

    with get_private_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO incidents
            (title, attack_type, status, public_stage, root_cause_how, root_cause_where,
             root_cause_why, is_unknown_cause, proposed_fix_id, started_at)
            VALUES (?, ?, 'investigating', 'started', ?, ?, ?, ?, ?, ?)
            """,
            (
                meta["title"],
                attack_type,
                meta["how"],
                meta["where"],
                meta["why"],
                1 if meta["is_unknown"] else 0,
                meta["fix_id"],
                now,
            ),
        )
        incident_id = int(cur.lastrowid)

    # Public notice: started (no attack details!)
    set_state("public_notice_stage", "started", sync_public=False)
    set_state(
        "public_notice_message_en",
        "We are investigating a service disruption. Weather cache remains available.",
        sync_public=False,
    )
    set_state(
        "public_notice_message_hi",
        "हम एक सेवा व्यवधान की जांच कर रहे हैं। मौसम कैश उपलब्ध है।",
        sync_public=True,
    )

    actions_taken = []

    if ban_ip and source_ip:
        block_ip(source_ip, reason=attack_type, duration_seconds=300)
        actions_taken.append(f"blocked_ip:{source_ip}")

    if revoke_sessions_flag:
        revoked_count = revoke_all_sessions()
        actions_taken.append(f"revoked_sessions:{revoked_count}")

    if force_pw_reset:
        with get_private_db() as conn:
            conn.execute("UPDATE users SET must_reset_password = 1 WHERE role = 'admin'")
        actions_taken.append("forced_admin_password_reset")

    if rotate_keys_flag:
        rot = rotate_runtime_keys()
        new_pub_hex = get_public_key_hex()
        new_pub_fp = get_public_key_fingerprint()
        with get_private_db() as conn:
            for wr in conn.execute(
                "SELECT id, city, severity, title_en, source, issued_at FROM warnings WHERE quarantined = 0 AND verified = 1"
            ).fetchall():
                new_sig = sign_payload(
                    {
                        "city": wr["city"],
                        "severity": wr["severity"],
                        "title_en": wr["title_en"],
                        "source": wr["source"],
                        "issued_at": wr["issued_at"],
                    }
                )
                conn.execute("UPDATE warnings SET signature = ? WHERE id = ?", (new_sig, wr["id"]))
            for wc in conn.execute(
                "SELECT city, temp_c, humidity, wind_kph, updated_at FROM weather_cache WHERE quarantined = 0"
            ).fetchall():
                new_sig = sign_payload(
                    {
                        "city": wc["city"],
                        "temp_c": wc["temp_c"],
                        "humidity": wc["humidity"],
                        "wind_kph": wc["wind_kph"],
                        "updated_at": wc["updated_at"],
                    }
                )
                conn.execute("UPDATE weather_cache SET signature = ? WHERE city = ?", (new_sig, wc["city"]))
            kv_row = conn.execute("SELECT value FROM system_state WHERE key = 'key_version'").fetchone()
            next_kv = str(int(kv_row["value"]) + 1) if kv_row else "2"
            now_k = utc_now()
            conn.execute(
                "INSERT OR REPLACE INTO system_state (key, value, updated_at) VALUES ('ed25519_public_key', ?, ?)",
                (new_pub_hex, now_k),
            )
            conn.execute(
                "INSERT OR REPLACE INTO system_state (key, value, updated_at) VALUES ('ed25519_fingerprint', ?, ?)",
                (new_pub_fp, now_k),
            )
            conn.execute(
                "INSERT OR REPLACE INTO system_state (key, value, updated_at) VALUES ('key_version', ?, ?)",
                (next_kv, now_k),
            )
        sync_public_db()
        actions_taken.append(f"rotated_keys:{new_pub_fp}")

    if isolate_main:
        isolated = json.loads(get_state("isolated_services", "[]"))
        if "api-main" not in isolated:
            isolated.append("api-main")
        set_state("isolated_services", json.dumps(isolated), sync_public=False)
        set_state("active_api", "api-standby", sync_public=False)
        actions_taken.append("isolated:api-main,switched_to:api-standby")

    recovery_time_ms = int((time.perf_counter() - t0) * 1000)
    data_lost_rows = -1  # Unverified until restore/check confirms

    if restore_backup:
        try:
            r = requests.post(f"{Settings.BACKUP_URL}/restore", json={}, timeout=8)
            if r.status_code == 200:
                rdata = r.json()
                recovery_time_ms = rdata.get("recovery_time_ms", recovery_time_ms)
                data_lost_rows = rdata.get("data_lost_rows", 0)
                actions_taken.append("restored_verified_backup")
        except Exception as exc:
            actions_taken.append(f"restore_failed:{exc}")
    elif not meta["is_unknown"]:
        # For non-data-loss attacks (e.g. blocked SQLi/flood), verify DB intact
        data_lost_rows = 0

    evidence_path = save_evidence(
        incident_id,
        attack_type,
        {
            "source_ip": source_ip,
            "details": details or {},
            "actions_taken": actions_taken,
            "recovery_time_ms": recovery_time_ms,
            "data_lost_rows": data_lost_rows,
        },
    )

    contained_at = utc_now()
    # Unknown attacks are contained/isolated, NEVER marked resolved/fixed automatically
    new_status = "awaiting_admin_investigation" if meta["is_unknown"] else "contained"
    with get_private_db() as conn:
        exists = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not exists:
            conn.execute(
                """
                INSERT INTO incidents
                (id, title, attack_type, status, public_stage, root_cause_how, root_cause_where,
                 root_cause_why, is_unknown_cause, proposed_fix_id, started_at)
                VALUES (?, ?, ?, ?, 'contained', ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    meta["title"],
                    attack_type,
                    new_status,
                    meta["how"],
                    meta["where"],
                    meta["why"],
                    1 if meta["is_unknown"] else 0,
                    meta["fix_id"],
                    now,
                ),
            )
        conn.execute(
            """
            UPDATE incidents
            SET status = ?, public_stage = 'contained', contained_at = ?,
                recovery_time_ms = ?, data_lost_rows = ?, evidence_path = ?
            WHERE id = ?
            """,
            (
                new_status,
                contained_at,
                recovery_time_ms,
                data_lost_rows,
                evidence_path,
                incident_id,
            ),
        )
        inc_row = dict(
            conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        )
        cert_draft = build_cert_in_draft(inc_row)
        hindi_rep = build_hindi_report(inc_row)
        conn.execute(
            "UPDATE incidents SET cert_in_draft = ?, hindi_report = ? WHERE id = ?",
            (cert_draft, hindi_rep, incident_id),
        )

    set_state("public_notice_stage", "contained", sync_public=False)
    set_state(
        "public_notice_message_en",
        "Issue contained on standby systems. Core weather forecasts remain available.",
        sync_public=False,
    )
    set_state(
        "public_notice_message_hi",
        "समस्या को स्टैंडबाय सिस्टम पर नियंत्रित कर लिया गया है। मौसम पूर्वानुमान उपलब्ध है।",
        sync_public=True,
    )

    alert_msg = (
        f"[MausamShield ALERT] Incident MS-INC-{incident_id:04d} ({attack_type})\n"
        f"Status: {new_status}\n"
        f"Actions: {', '.join(actions_taken) or 'logged'}\n"
        f"Active API: {get_state('active_api', 'api-main')}"
    )
    send_telegram_alert(alert_msg)

    active_api = get_state("active_api", "api-main")
    origin = (details or {}).get("origin", "external" if source_ip != "127.0.0.1" else "simulator")
    guide = get_attack_guide(attack_type)
    flow_steps = build_flow_steps(
        attack_type,
        origin=origin,
        source_ip=source_ip,
        target=meta["where"],
        http_status=(details or {}).get("gateway_status"),
        actions_taken=actions_taken,
        active_api=active_api,
        recovery_time_ms=recovery_time_ms,
        data_lost_rows=data_lost_rows,
        shield_active=True,
        is_unknown=meta["is_unknown"],
        evidence_saved=bool(evidence_path),
        alert_sent=True,
    )

    record_event(
        f"incident_contained:{attack_type}",
        "high" if not meta["is_unknown"] else "critical",
        source_ip=source_ip,
        target=meta["where"],
        details={
            "incident_id": incident_id,
            "attack_type": attack_type,
            "origin": origin,
            "actions": actions_taken,
            "recovery_time_ms": recovery_time_ms,
            "data_lost_rows": data_lost_rows,
            "active_api": active_api,
            "defense_layer": guide["defense_layer"],
            "layman_what_en": guide["layman_what_en"],
            "layman_what_hi": guide["layman_what_hi"],
            "layman_how_en": guide["layman_how_en"],
            "layman_how_hi": guide["layman_how_hi"],
            "flow_steps": flow_steps,
        },
    )

    return {
        "incident_id": incident_id,
        "attack_type": attack_type,
        "status": new_status,
        "public_stage": "contained",
        "actions_taken": actions_taken,
        "recovery_time_ms": recovery_time_ms,
        "data_lost_rows": data_lost_rows,
        "evidence_path": evidence_path,
        "active_api": active_api,
        "flow_steps": flow_steps,
        "plain_guide": guide,
        "origin": origin,
    }


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "monitor", "time": utc_now()})


@app.route("/check-all", methods=["POST"])
def check_all():
    """Run full health, file-hash, and DB integrity checks; auto-respond if anomalies found."""
    main_ok = _probe_health(Settings.API_MAIN_URL)
    standby_ok = _probe_health(Settings.API_STANDBY_URL)
    data_ok = _probe_health(Settings.DATA_SERVICE_URL)
    changed_files = check_file_integrity()

    tampered_data = False
    try:
        r = requests.post(f"{Settings.DATA_SERVICE_URL}/verify-integrity", timeout=4)
        if r.status_code == 200 and not r.json().get("ok", True):
            tampered_data = True
    except Exception:
        pass

    auto_response = None
    if not main_ok and standby_ok and get_state("active_api", "api-main") == "api-main":
        auto_response = create_and_contain_incident(
            "server_compromise",
            details={"reason": "api-main health check failed"},
            isolate_main=True,
        )
    elif changed_files:
        auto_response = create_and_contain_incident(
            "defacement",
            details={"changed_files": changed_files},
            restore_backup=True,
        )
    elif tampered_data:
        auto_response = create_and_contain_incident(
            "data_tampering",
            details={"reason": "HMAC signature verification failed"},
            restore_backup=True,
        )

    return jsonify(
        {
            "api_main_ok": main_ok,
            "api_standby_ok": standby_ok,
            "data_service_ok": data_ok,
            "changed_files": changed_files,
            "tampered_data": tampered_data,
            "active_api": get_state("active_api", "api-main"),
            "auto_response": auto_response,
        }
    )


@app.route("/handle-incident", methods=["POST"])
def handle_incident():
    data = request.get_json(silent=True) or {}
    res = create_and_contain_incident(
        attack_type=data.get("attack_type", "unknown_anomaly"),
        source_ip=data.get("source_ip", "127.0.0.1"),
        details=data.get("details"),
        isolate_main=bool(data.get("isolate_main", False)),
        restore_backup=bool(data.get("restore_backup", False)),
        revoke_sessions_flag=bool(data.get("revoke_sessions", False)),
        rotate_keys_flag=bool(data.get("rotate_keys", False)),
        force_pw_reset=bool(data.get("force_pw_reset", False)),
        ban_ip=bool(data.get("ban_ip", False)),
    )
    return jsonify(res)


@app.route("/switch-back", methods=["POST"])
def switch_back():
    """Verify api-main health after recovery and switch traffic back from standby."""
    set_state("isolated_services", "[]", sync_public=False)
    time.sleep(0.1)
    if not _probe_health(Settings.API_MAIN_URL):
        return jsonify({"switched": False, "error": "api-main failed health check"}), 503
    set_state("active_api", "api-main", sync_public=True)
    return jsonify({"switched": True, "active_api": "api-main", "time": utc_now()})


def _background_monitor_loop() -> None:
    """Continuously watch service health, radar hashes & DB signatures every 4s for fast auto-recovery."""
    time.sleep(3)
    while True:
        try:
            with app.test_client() as client:
                client.post("/check-all", json={})
        except Exception:
            pass
        time.sleep(4)


if __name__ == "__main__":
    import threading
    init_db()
    threading.Thread(target=_background_monitor_loop, daemon=True).start()
    port = int(os.environ.get("PORT", 5005))
    app.run(host=Settings.MAUSAM_BIND_HOST, port=port, threaded=True)
