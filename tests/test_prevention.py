"""Tests for prevention controls: WAF, rate limit, password policy, TOTP, CSRF, honeypot, allowlist, encryption."""

import pytest
import requests

from services.common.config import Settings
from services.common.crypto import decrypt_sensitive, encrypt_sensitive, validate_password_strength
from services.common.db import get_private_db
from services.common.security import GLOBAL_RATE_LIMITER, safe_outbound_get, unblock_ip


def test_waf_blocks_sqli_and_xss_and_redirect(live_cluster):
    gw = live_cluster["gateway"]
    r_sqli = requests.get(f"{gw}/api/weather?city=' OR 1=1 --", timeout=6)
    assert r_sqli.status_code == 403

    r_xss = requests.get(f"{gw}/api/weather?city=<script>alert(1)</script>", timeout=6)
    assert r_xss.status_code == 403

    r_redir = requests.get(f"{gw}/api/weather?next=https://evil.example.com", timeout=6)
    assert r_redir.status_code == 403


def test_deny_by_default_routes(live_cluster):
    gw = live_cluster["gateway"]
    r = requests.get(f"{gw}/api/internal-secret", timeout=6)
    assert r.status_code == 404


def test_honeypot_triggers_temporary_ban(live_cluster):
    gw = live_cluster["gateway"]
    attacker_ip = "203.0.113.199"
    r1 = requests.get(f"{gw}/.env", headers={"X-Forwarded-For": attacker_ip}, timeout=3)
    assert r1.status_code == 404

    r2 = requests.get(f"{gw}/api/weather", headers={"X-Forwarded-For": attacker_ip}, timeout=3)
    assert r2.status_code == 403
    unblock_ip(attacker_ip)


def test_rate_limiter_blocks_flood(live_cluster):
    gw = live_cluster["gateway"]
    GLOBAL_RATE_LIMITER.reset()
    flood_ip = "203.0.113.200"
    statuses = []
    for _ in range(70):
        r = requests.get(f"{gw}/api/weather", headers={"X-Forwarded-For": flood_ip}, timeout=3)
        statuses.append(r.status_code)
        if r.status_code == 429:
            break
    assert 429 in statuses
    unblock_ip(flood_ip)
    GLOBAL_RATE_LIMITER.reset()


def test_weak_password_rejected_and_csrf_enforced(live_cluster, admin_headers):
    ok, _ = validate_password_strength("password123")
    assert not ok
    ok2, _ = validate_password_strength("Strong@Mausam#2026")
    assert ok2

    # Missing CSRF token must be rejected
    r = requests.post(
        f"{live_cluster['admin']}/admin/shield",
        headers={"X-Admin-Token": admin_headers["X-Admin-Token"]},
        json={"enabled": True},
        timeout=3,
    )
    assert r.status_code == 403


def test_outbound_allowlist_blocks_arbitrary_hosts():
    with pytest.raises(PermissionError):
        safe_outbound_get("https://evil-exfil.example.com/steal")


def test_sensitive_data_encrypted_at_rest(live_cluster):
    sample = "@mausam_citizen_99"
    ct = encrypt_sensitive(sample)
    assert sample not in ct
    assert decrypt_sensitive(ct) == sample

    with get_private_db() as conn:
        row = conn.execute("SELECT totp_secret_enc FROM users WHERE username = ?", (Settings.ADMIN_USERNAME,)).fetchone()
        assert Settings.ADMIN_TOTP_SECRET not in row["totp_secret_enc"]
