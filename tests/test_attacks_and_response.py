"""Tests for all 11 simulator attacks + unknown anomaly, detection, isolation, failover & evidence."""

from pathlib import Path
import requests

from services.common.security import GLOBAL_RATE_LIMITER, unblock_ip


ALL_SIMULATOR_ATTACKS = [
    "sql_injection",
    "brute_force",
    "weak_password",
    "flood",
    "defacement",
    "data_tampering",
    "malicious_redirect",
    "server_compromise",
    "stolen_credentials",
    "malicious_upload",
    "bad_dependency",
    "unknown_anomaly",
]


def test_all_simulator_attacks_and_unknown_anomaly(live_cluster, admin_headers):
    admin = live_cluster["admin"]
    gw = live_cluster["gateway"]

    for atk in ALL_SIMULATOR_ATTACKS:
        GLOBAL_RATE_LIMITER.reset()
        r = requests.post(
            f"{admin}/admin/simulate",
            headers=admin_headers,
            json={"attack_type": atk},
            timeout=10,
        )
        assert r.status_code == 200, f"{atk} failed: {r.text}"
        # Public weather must remain available throughout every attack
        pub = requests.get(f"{gw}/api/weather", timeout=4)
        assert pub.status_code == 200
        assert len(pub.json()["cities"]) >= 8

        # Re-login if stolen_credentials revoked sessions
        if atk == "stolen_credentials":
            import pyotp
            from services.common.config import Settings

            totp = pyotp.TOTP(Settings.ADMIN_TOTP_SECRET).now()
            lr = requests.post(
                f"{admin}/admin/auth/login",
                json={
                    "username": Settings.ADMIN_USERNAME,
                    "password": Settings.ADMIN_INITIAL_PASSWORD,
                    "totp": totp,
                },
                timeout=5,
            )
            assert lr.status_code == 200
            admin_headers["X-Admin-Token"] = lr.json()["token"]
            admin_headers["X-CSRF-Token"] = lr.json()["csrf_token"]

    # Verify unknown_anomaly is marked awaiting_admin_investigation and never claimed fixed
    ov = requests.get(f"{admin}/admin/overview", headers=admin_headers, timeout=5).json()
    unknown_incs = [i for i in ov["incidents"] if i["attack_type"] == "unknown_anomaly"]
    assert unknown_incs
    latest_unknown = unknown_incs[0]
    assert latest_unknown["is_unknown_cause"] == 1
    assert latest_unknown["status"] == "awaiting_admin_investigation"
    assert "Unknown" in latest_unknown["root_cause_how"]
    assert Path(latest_unknown["evidence_path"]).exists()

    # Clean up temporary bans for subsequent tests
    for ip in ("203.0.113.55", "203.0.113.77", "198.51.100.42", "198.51.100.99"):
        unblock_ip(ip)
    requests.post(f"{live_cluster['monitor']}/switch-back", json={}, timeout=5)
