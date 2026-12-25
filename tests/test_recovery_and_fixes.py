"""Tests for backup, append-only copy, verified restore (RTO/RPO), root-cause approval, replay, and rollback."""

from pathlib import Path
import requests

from services.common.config import Settings


def test_backup_append_only_and_verified_restore(live_cluster):
    b_url = live_cluster["backup"]
    b_res = requests.post(f"{b_url}/backup", json={"backup_type": "scheduled"}, timeout=5)
    assert b_res.status_code == 201
    b_data = b_res.json()
    assert Path(b_data["file_path"]).exists()
    assert Path(b_data["append_only_path"]).exists()

    # Simulate primary backup deletion; restore must fall back to append-only copy
    Path(b_data["file_path"]).unlink()
    r_res = requests.post(f"{b_url}/restore", json={"backup_id": b_data["id"]}, timeout=5)
    assert r_res.status_code == 200
    r_data = r_res.json()
    assert r_data["ok"] is True
    assert r_data["sha256_verified"] is True
    assert r_data["recovery_time_ms"] >= 0
    assert r_data["data_lost_rows"] == 0


def test_approve_fix_replay_and_rollback(live_cluster, admin_headers):
    admin = live_cluster["admin"]
    # Trigger a known incident
    sim = requests.post(
        f"{admin}/admin/simulate",
        headers=admin_headers,
        json={"attack_type": "sql_injection"},
        timeout=8,
    )
    assert sim.status_code == 200
    inc_id = sim.json()["incident"]["incident_id"]

    # Simulate regression failure -> must roll back
    rb = requests.post(
        f"{admin}/admin/incidents/{inc_id}/approve-fix",
        headers=admin_headers,
        json={"simulate_regression_failure": True},
        timeout=5,
    )
    assert rb.status_code == 409
    assert rb.json()["rolled_back"] is True

    # Approve real fix -> passes replay and resolves incident
    ok = requests.post(
        f"{admin}/admin/incidents/{inc_id}/approve-fix",
        headers=admin_headers,
        json={},
        timeout=5,
    )
    assert ok.status_code == 200
    assert ok.json()["applied"] is True
    assert ok.json()["regression_passed"] is True
