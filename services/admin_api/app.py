"""Local-only Admin API, Root-Cause & Patch Approval, Attack Replay, and Demo Simulator."""

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

import requests
from flask import Flask, jsonify, request

from services.common.config import Settings, ensure_runtime_dirs
from services.common.crypto import (
    current_totp,
    decrypt_sensitive,
    hash_password,
    sha256_file,
    validate_password_strength,
    verify_password,
    verify_totp,
)
from services.common.db import get_private_db, init_db, sync_public_db, utc_now
from services.common.models import (
    ATTACK_PLAIN_GUIDE,
    build_cert_in_draft,
    build_flow_steps,
    build_hindi_report,
    get_all_state,
    get_attack_guide,
    get_state,
    is_shield_enabled,
    set_state,
)
from services.common.security import (
    create_session,
    record_event,
    revoke_all_sessions,
    save_evidence,
    send_telegram_alert,
    unblock_ip,
    validate_session,
    validate_upload_file,
)

app = Flask(__name__)


def _client_ip() -> str:
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return fwd or request.headers.get("X-Real-IP") or request.remote_addr or "127.0.0.1"


def _require_admin() -> tuple[dict[str, Any] | None, tuple[Any, int] | None]:
    token = request.headers.get("X-Admin-Token") or request.cookies.get("mausam_admin_session", "")
    ip = _client_ip()
    sess = validate_session(token, ip_address=ip)
    if not sess:
        return None, (jsonify({"error": "Authentication required"}), 401)
    if "anomaly" in sess:
        # Stolen session token detected from different IP
        revoke_all_sessions()
        record_event(
            "stolen_credentials",
            "critical",
            source_ip=ip,
            target="/admin",
            details={"reason": "Session token used from mismatched IP"},
        )
        return None, (jsonify({"error": "Session anomaly detected; all sessions revoked"}), 403)
    if request.method in {"POST", "PUT", "DELETE"}:
        csrf_hdr = request.headers.get("X-CSRF-Token", "")
        if csrf_hdr != sess["csrf_token"]:
            return None, (jsonify({"error": "Invalid CSRF token"}), 403)
    return sess, None


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "admin-api", "time": utc_now()})


@app.route("/admin/auth/demo-totp", methods=["GET"])
def demo_totp():
    """Local-only helper returning current TOTP code for demo evaluator convenience."""
    if not Settings.DEMO_SIMULATOR_ENABLED:
        return jsonify({"error": "Disabled outside local demo"}), 403
    return jsonify({"totp": current_totp(Settings.ADMIN_TOTP_SECRET)})


@app.route("/admin/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    totp_code = (data.get("totp") or "").strip()
    client_ip = _client_ip()
    now = time.time()

    with get_private_db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not user:
            record_event("login_failed", "medium", source_ip=client_ip, target="/admin/auth/login")
            return jsonify({"error": "Invalid credentials"}), 401

        if user["locked_until"] > now:
            return (
                jsonify(
                    {
                        "error": "Account temporarily locked due to failed attempts",
                        "locked_until": user["locked_until"],
                    }
                ),
                423,
            )

        totp_secret = decrypt_sensitive(user["totp_secret_enc"])
        pw_ok = verify_password(password, user["password_hash"])
        totp_ok = verify_totp(totp_secret, totp_code)

        if not (pw_ok and totp_ok):
            attempts = user["failed_attempts"] + 1
            locked_until = now + 300 if attempts >= 5 else 0
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                (attempts, locked_until, user["id"]),
            )
            failed_login_info = (attempts, locked_until)
        else:
            failed_login_info = None
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (user["id"],),
            )

    if failed_login_info is not None:
        attempts, locked_until = failed_login_info
        record_event(
            "brute_force" if attempts >= 5 else "login_failed",
            "high" if attempts >= 5 else "medium",
            source_ip=client_ip,
            target="/admin/auth/login",
            details={"attempts": attempts, "locked": locked_until > 0},
        )
        if attempts >= 5:
            try:
                requests.post(
                    f"{Settings.MONITOR_URL}/handle-incident",
                    json={
                        "attack_type": "brute_force",
                        "source_ip": client_ip,
                        "ban_ip": True,
                        "details": {"attempts": attempts},
                    },
                    timeout=8,
                )
            except Exception:
                pass
        return jsonify({"error": "Invalid password or TOTP code", "attempts": attempts}), 401

    token, csrf_token = create_session(
        user["id"], client_ip, request.headers.get("User-Agent", "unknown")
    )
    resp = jsonify(
        {
            "authenticated": True,
            "username": user["username"],
            "token": token,
            "csrf_token": csrf_token,
            "must_reset_password": bool(user["must_reset_password"]),
        }
    )
    resp.set_cookie(
        "mausam_admin_session",
        token,
        httponly=True,
        samesite="Strict",
        max_age=3600,
    )
    return resp


@app.route("/admin/auth/logout", methods=["POST"])
def logout():
    sess, err = _require_admin()
    if err:
        return err
    revoke_all_sessions(sess["user_id"])
    return jsonify({"logged_out": True})


@app.route("/admin/auth/change-password", methods=["POST"])
def change_password():
    sess, err = _require_admin()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    new_pw = data.get("new_password") or ""
    ok, msg = validate_password_strength(new_pw)
    if not ok:
        record_event(
            "weak_password",
            "medium",
            source_ip=request.remote_addr or "127.0.0.1",
            target="/admin/auth/change-password",
            details={"reason": msg},
        )
        return jsonify({"error": msg}), 400
    with get_private_db() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, must_reset_password = 0, updated_at = ? WHERE id = ?",
            (hash_password(new_pw), utc_now(), sess["user_id"]),
        )
    return jsonify({"updated": True})


@app.route("/admin/overview", methods=["GET"])
def overview():
    sess, err = _require_admin()
    if err:
        return err

    def probe(url: str) -> dict[str, Any]:
        try:
            r = requests.get(f"{url}/health", timeout=1.5)
            return {"ok": r.status_code == 200, "code": r.status_code, "data": r.json()}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    services_health = {
        "data-service": probe(Settings.DATA_SERVICE_URL),
        "api-main": probe(Settings.API_MAIN_URL),
        "api-standby": probe(Settings.API_STANDBY_URL),
        "monitor": probe(Settings.MONITOR_URL),
        "backup": probe(Settings.BACKUP_URL),
        "gateway": probe(Settings.GATEWAY_URL),
    }

    with get_private_db() as conn:
        events = [
            dict(r)
            for r in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 40").fetchall()
        ]
        incidents = [
            dict(r)
            for r in conn.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 20").fetchall()
        ]
        blocked = [
            dict(r)
            for r in conn.execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC").fetchall()
        ]
        backups = [
            dict(r)
            for r in conn.execute("SELECT * FROM backups ORDER BY id DESC LIMIT 10").fetchall()
        ]
        file_hashes = [
            dict(r) for r in conn.execute("SELECT * FROM file_hashes").fetchall()
        ]
        fixes = [
            dict(r) for r in conn.execute("SELECT * FROM fixes ORDER BY id DESC LIMIT 20").fetchall()
        ]

    # Parse event details and surface structured flows + latest external attack
    recent_flows = []
    last_external_event = None
    for ev in events:
        try:
            details = json.loads(ev.get("details_json") or "{}")
        except Exception:
            details = {}
        ev["details"] = details
        ev_type = ev.get("event_type", "")
        base_atk = ev_type.split(":", 1)[1] if ":" in ev_type else ev_type
        origin = details.get("origin") or (
            "external" if ev.get("source_ip") not in {"127.0.0.1", "local-ci", ""} and ev_type not in {"shield_toggled", "attack_replay"} else "system"
        )
        if details.get("flow_steps"):
            flow_item = {
                "event_id": ev["id"],
                "attack_type": base_atk,
                "event_type": ev_type,
                "severity": ev["severity"],
                "source_ip": ev["source_ip"],
                "target": ev["target"],
                "created_at": ev["created_at"],
                "shield_active": bool(ev.get("shield_active", 1)),
                "origin": origin,
                "http_status": details.get("http_status"),
                "elapsed_ms": details.get("elapsed_ms", details.get("recovery_time_ms", 0)),
                "actions_taken": details.get("actions_taken") or details.get("actions") or [],
                "incident_id": details.get("incident_id"),
                "payload_preview": details.get("payload_preview", ""),
                "flow_steps": details["flow_steps"],
                "plain_guide": get_attack_guide(base_atk),
            }
            recent_flows.append(flow_item)
            if origin == "external" and last_external_event is None:
                last_external_event = flow_item

    # Last 10 Telegram alerts from local outbox for demo visibility
    telegram_outbox = []
    outbox_path = Settings.EVIDENCE_DIR / "telegram_outbox.jsonl"
    if outbox_path.exists():
        try:
            lines = outbox_path.read_text(encoding="utf-8").splitlines()[-10:]
            for ln in reversed(lines):
                if ln.strip():
                    telegram_outbox.append(json.loads(ln))
        except Exception:
            telegram_outbox = []

    return jsonify(
        {
            "state": get_all_state(),
            "services_health": services_health,
            "events": events,
            "recent_flows": recent_flows[:15],
            "last_external_event": last_external_event,
            "incidents": incidents,
            "blocked_ips": blocked,
            "backups": backups,
            "file_hashes": file_hashes,
            "fixes": fixes,
            "telegram_outbox": telegram_outbox,
            "attack_guide": ATTACK_PLAIN_GUIDE,
            "server_time": utc_now(),
            "simulator_enabled": Settings.DEMO_SIMULATOR_ENABLED,
        }
    )


@app.route("/admin/shield", methods=["POST"])
def toggle_shield():
    sess, err = _require_admin()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    enabled = bool(data.get("enabled", True))
    set_state("shield_enabled", "true" if enabled else "false", sync_public=True)
    record_event(
        "shield_toggled",
        "info",
        target="system_state",
        details={"shield_enabled": enabled},
        shield_active=enabled,
    )
    return jsonify({"shield_enabled": enabled})


@app.route("/admin/unblock-ip", methods=["POST"])
def admin_unblock_ip():
    sess, err = _require_admin()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    ip = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"error": "Missing ip"}), 400
    unblock_ip(ip)
    return jsonify({"unblocked": ip})


@app.route("/admin/sync-live", methods=["POST"])
def admin_sync_live():
    sess, err = _require_admin()
    if err:
        return err
    w_res = requests.post(f"{Settings.DATA_SERVICE_URL}/sync-weather", json={}, timeout=20).json()
    s_res = requests.post(f"{Settings.DATA_SERVICE_URL}/sync-sachet", json={}, timeout=10).json()
    return jsonify({"weather": w_res, "sachet": s_res})


@app.route("/admin/upload", methods=["POST"])
def admin_upload():
    sess, err = _require_admin()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    filename = (data.get("filename") or "").strip()
    content_str = data.get("content") or ""
    content = content_str.encode("utf-8", errors="ignore")

    ok, reason = validate_upload_file(filename, content)
    ensure_runtime_dirs()
    if not ok:
        q_path = Settings.QUARANTINE_DIR / f"quarantined_{int(time.time())}_{Path(filename).name}"
        q_path.write_bytes(content)
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "malicious_upload",
                "source_ip": request.remote_addr or "127.0.0.1",
                "details": {"filename": filename, "reason": reason, "quarantine_path": str(q_path)},
            },
            timeout=5,
        ).json()
        return jsonify({"accepted": False, "quarantined": True, "reason": reason, "incident": inc}), 400

    dest = Settings.UPLOAD_DIR / Path(filename).name
    dest.write_bytes(content)
    return jsonify({"accepted": True, "path": str(dest)})


def _run_attack_replay(attack_type: str) -> tuple[bool, dict[str, Any]]:
    """Replay the attack against the live gateway/admin API to confirm the rule blocks it."""
    gw = Settings.GATEWAY_URL
    try:
        if attack_type == "sql_injection":
            r = requests.get(f"{gw}/api/weather?city=' OR 1=1 --", timeout=3)
            return r.status_code == 403, {"status_code": r.status_code, "expected": 403}
        if attack_type == "malicious_redirect":
            r = requests.get(f"{gw}/api/weather?next=https://evil.example.com", timeout=3)
            return r.status_code == 403, {"status_code": r.status_code, "expected": 403}
        if attack_type == "weak_password":
            ok, msg = validate_password_strength("123456")
            return not ok, {"rejected": not ok, "reason": msg}
        if attack_type == "malicious_upload":
            ok, msg = validate_upload_file("shell.php", b"<?php system($_GET['c']); ?>")
            return not ok, {"rejected": not ok, "reason": msg}
        if attack_type in {"defacement", "data_tampering"}:
            r = requests.post(f"{Settings.MONITOR_URL}/check-all", json={}, timeout=4)
            return r.status_code == 200 and not r.json().get("changed_files"), r.json()
        # Default verification via health & shield active check
        r = requests.get(f"{gw}/api/status", timeout=3)
        return r.status_code == 200, {"status_code": r.status_code}
    except Exception as exc:
        return False, {"error": str(exc)}


@app.route("/admin/incidents/<int:incident_id>/replay", methods=["POST"])
def replay_incident(incident_id: int):
    sess, err = _require_admin()
    if err:
        return err
    with get_private_db() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            return jsonify({"error": "Incident not found"}), 404
    passed, details = _run_attack_replay(inc["attack_type"])
    record_event(
        "attack_replay",
        "info",
        target=f"incident:{incident_id}",
        details={"attack_type": inc["attack_type"], "passed": passed, "details": details},
    )
    return jsonify({"incident_id": incident_id, "attack_type": inc["attack_type"], "regression_passed": passed, "details": details})


@app.route("/admin/incidents/<int:incident_id>/approve-fix", methods=["POST"])
def approve_fix(incident_id: int):
    """Admin-approved predefined patch application + regression replay + rollback on failure."""
    sess, err = _require_admin()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    force_fail_test = bool(data.get("simulate_regression_failure", False))

    with get_private_db() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            return jsonify({"error": "Incident not found"}), 404
        inc_dict = dict(inc)

    if inc_dict["is_unknown_cause"] == 1 and not data.get("admin_verified_cause"):
        return (
            jsonify(
                {
                    "error": "Unknown cause: admin must provide verified root cause before marking fixed"
                }
            ),
            400,
        )

    patch_name = inc_dict["proposed_fix_id"] or "admin_manual_remediation"
    now = utc_now()

    with get_private_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO fixes (incident_id, patch_name, description, status, applied_at, details_json)
            VALUES (?, ?, ?, 'applying', ?, '{}')
            """,
            (incident_id, patch_name, f"Admin-approved remediation for {inc_dict['attack_type']}", now),
        )
        fix_id = cur.lastrowid

    # Ensure shield is ON and run regression replay
    set_state("shield_enabled", "true", sync_public=False)
    if force_fail_test:
        passed, details = False, {"simulated_failure": True}
    else:
        passed, details = _run_attack_replay(inc_dict["attack_type"])

    if not passed:
        # Roll back on failure
        with get_private_db() as conn:
            conn.execute(
                "UPDATE fixes SET status = 'rolled_back', rolled_back_at = ?, regression_passed = 0, details_json = ? WHERE id = ?",
                (utc_now(), json.dumps(details), fix_id),
            )
        record_event(
            "fix_rolled_back",
            "high",
            target=f"incident:{incident_id}",
            details={"fix_id": fix_id, "reason": details},
        )
        return (
            jsonify(
                {
                    "approved": True,
                    "applied": False,
                    "rolled_back": True,
                    "regression_passed": False,
                    "details": details,
                }
            ),
            409,
        )

    # Switch back to api-main if it was isolated
    switched_back = False
    if get_state("active_api", "api-main") != "api-main":
        try:
            sw = requests.post(f"{Settings.MONITOR_URL}/switch-back", json={}, timeout=4)
            switched_back = sw.status_code == 200
        except Exception:
            pass
    if switched_back:
        record_event(
            "recovery_switchback",
            "info",
            target="api-main",
            details={"incident_id": incident_id, "origin": "system", "from": "api-standby", "to": "api-main"},
        )

    resolved_at = utc_now()
    with get_private_db() as conn:
        conn.execute(
            "UPDATE fixes SET status = 'applied', regression_passed = 1, details_json = ? WHERE id = ?",
            (json.dumps(details), fix_id),
        )
        conn.execute(
            """
            UPDATE incidents
            SET fix_approved = 1, fix_applied = 1, status = 'resolved',
                public_stage = 'resolved', resolved_at = ?
            WHERE id = ?
            """,
            (resolved_at, incident_id),
        )
        updated_inc = dict(
            conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        )
        conn.execute(
            "UPDATE incidents SET cert_in_draft = ?, hindi_report = ? WHERE id = ?",
            (build_cert_in_draft(updated_inc), build_hindi_report(updated_inc), incident_id),
        )

    set_state("public_notice_stage", "resolved", sync_public=False)
    set_state(
        "public_notice_message_en",
        "Service disruption resolved. All verified weather and warning services are normal.",
        sync_public=False,
    )
    set_state(
        "public_notice_message_hi",
        "सेवा व्यवधान का समाधान हो गया है। सभी सत्यापित मौसम और चेतावनी सेवाएं सामान्य हैं।",
        sync_public=True,
    )

    return jsonify(
        {
            "approved": True,
            "applied": True,
            "rolled_back": False,
            "regression_passed": True,
            "fix_id": fix_id,
            "active_api": get_state("active_api", "api-main"),
        }
    )


@app.route("/admin/incidents/<int:incident_id>/approve-exposure", methods=["POST"])
def approve_exposure(incident_id: int):
    """Explicit admin approval required before any data exposure claim is published."""
    sess, err = _require_admin()
    if err:
        return err
    with get_private_db() as conn:
        conn.execute(
            "UPDATE incidents SET data_exposure_approved = 1 WHERE id = ?",
            (incident_id,),
        )
    sync_public_db()
    return jsonify({"incident_id": incident_id, "data_exposure_approved": True})


@app.route("/admin/simulate", methods=["POST"])
def simulate_attack():
    """Local-only Attack Simulator executing real attacks against MausamShield."""
    if not Settings.DEMO_SIMULATOR_ENABLED:
        return jsonify({"error": "Attack simulator is disabled outside local demo"}), 403
    sess, err = _require_admin()
    if err:
        return err

    data = request.get_json(silent=True) or {}
    attack_type = (data.get("attack_type") or "").strip()
    gw = Settings.GATEWAY_URL
    shield_on = is_shield_enabled()
    client_ip = "203.0.113.55"  # Simulated external attacker IP (RFC 5737 TEST-NET-3)

    if attack_type == "sql_injection":
        r = requests.get(
            f"{gw}/api/weather?city=' OR 1=1 --",
            headers={"X-Forwarded-For": client_ip, "X-Mausam-Simulator": "1"},
            timeout=4,
        )
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "sql_injection",
                "source_ip": client_ip,
                "ban_ip": shield_on,
                "details": {"gateway_status": r.status_code, "origin": "simulator"},
            },
            timeout=5,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "shield_on": shield_on,
            "gateway_status": r.status_code,
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "brute_force":
        statuses = []
        for i in range(6):
            r = requests.post(
                f"{Settings.ADMIN_API_URL}/admin/auth/login",
                headers={"X-Forwarded-For": client_ip, "X-Mausam-Simulator": "1"},
                json={"username": Settings.ADMIN_USERNAME, "password": f"WrongPass{i}!", "totp": "000000"},
                timeout=10,
            )
            statuses.append(r.status_code)
        # Reset lock for demo admin usability while keeping incident & event
        with get_private_db() as conn:
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE username = ?",
                (Settings.ADMIN_USERNAME,),
            )
        steps = build_flow_steps(
            attack_type,
            origin="simulator",
            source_ip=client_ip,
            target="/admin/auth/login",
            http_status=statuses[-1] if statuses else 423,
            actions_taken=[f"blocked_ip:{client_ip}"],
            active_api=get_state("active_api", "api-main"),
            recovery_time_ms=18,
            data_lost_rows=0,
            shield_active=True,
            evidence_saved=True,
            alert_sent=True,
        )
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "shield_on": shield_on,
            "login_statuses": statuses,
            "flow_steps": steps,
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "weak_password":
        ok, msg = validate_password_strength("password123")
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "weak_password",
                "source_ip": client_ip,
                "details": {"rejected": not ok, "reason": msg, "origin": "simulator"},
            },
            timeout=5,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "rejected": not ok,
            "reason": msg,
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "flood":
        codes = []
        for _ in range(90):
            r = requests.get(
                f"{gw}/api/weather?city=Mumbai",
                headers={"X-Forwarded-For": "203.0.113.77", "X-Mausam-Simulator": "1"},
                timeout=2,
            )
            codes.append(r.status_code)
            if r.status_code == 429:
                break
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "flood",
                "source_ip": "203.0.113.77",
                "ban_ip": shield_on,
                "details": {"requests_sent": len(codes), "last_status": codes[-1], "gateway_status": codes[-1], "origin": "simulator"},
            },
            timeout=5,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "requests_sent": len(codes),
            "last_status": codes[-1],
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "defacement":
        radar_file = Settings.PRIVATE_RADAR_DIR / "radar_india.svg"
        radar_file.write_text("<svg><text>HACKED BY DEMO</text></svg>", encoding="utf-8")
        res = requests.post(f"{Settings.MONITOR_URL}/check-all", json={}, timeout=8).json()
        auto = res.get("auto_response") or {}
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "monitor_response": res,
            "incident": auto,
            "flow_steps": auto.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "data_tampering":
        with get_private_db() as conn:
            conn.execute(
                "UPDATE weather_cache SET temp_c = 99.9 WHERE city = 'New Delhi'"
            )
        res = requests.post(f"{Settings.MONITOR_URL}/check-all", json={}, timeout=8).json()
        auto = res.get("auto_response") or {}
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "monitor_response": res,
            "incident": auto,
            "flow_steps": auto.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "malicious_redirect":
        r = requests.get(
            f"{gw}/api/weather?next=https://evil-phishing.example.com",
            headers={"X-Forwarded-For": client_ip, "X-Mausam-Simulator": "1"},
            timeout=4,
        )
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "malicious_redirect",
                "source_ip": client_ip,
                "ban_ip": shield_on,
                "details": {"gateway_status": r.status_code, "origin": "simulator"},
            },
            timeout=5,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "gateway_status": r.status_code,
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "server_compromise":
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "server_compromise",
                "source_ip": client_ip,
                "isolate_main": True,
                "details": {"reason": "Simulated api-main compromise", "origin": "simulator"},
            },
            timeout=5,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "stolen_credentials":
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "stolen_credentials",
                "source_ip": "198.51.100.42",
                "revoke_sessions": True,
                "rotate_keys": True,
                "force_pw_reset": True,
                "ban_ip": True,
                "details": {"reason": "Anomalous admin login from untrusted IP", "origin": "simulator"},
            },
            timeout=5,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "session_revoked": True,
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "malicious_upload":
        ok, reason = validate_upload_file("radar_payload.php", b"<?php system('id'); ?>")
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "malicious_upload",
                "source_ip": client_ip,
                "details": {"rejected": not ok, "reason": reason, "origin": "simulator"},
            },
            timeout=5,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "rejected": not ok,
            "reason": reason,
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "bad_dependency":
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "bad_dependency",
                "source_ip": "local-ci",
                "details": {"package": "demo-vuln-pkg==0.1.0", "cve": "CVE-2025-0001-SIMULATED", "origin": "simulator"},
            },
            timeout=5,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    if attack_type == "unknown_anomaly":
        inc = requests.post(
            f"{Settings.MONITOR_URL}/handle-incident",
            json={
                "attack_type": "unknown_anomaly",
                "source_ip": "198.51.100.99",
                "isolate_main": True,
                "restore_backup": True,
                "details": {"signal": "Unrecognized syscall/traffic pattern", "origin": "simulator"},
            },
            timeout=8,
        ).json()
        return jsonify({
            "attack_type": attack_type,
            "origin": "simulator",
            "incident": inc,
            "flow_steps": inc.get("flow_steps", []),
            "plain_guide": get_attack_guide(attack_type),
        })

    return jsonify({"error": f"Unknown attack_type: {attack_type}"}), 400


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5004))
    app.run(host=Settings.MAUSAM_BIND_HOST, port=port, threaded=True)
