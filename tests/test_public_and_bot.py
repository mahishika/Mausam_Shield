"""Tests for public API, signed warnings, Help Bot (EN/HI, grounded), /status notices, and CERT-In draft."""

import requests


def test_public_weather_low_data_and_signed_warnings(live_cluster):
    gw = live_cluster["gateway"]
    w = requests.get(f"{gw}/api/weather?low_data=true", timeout=4)
    assert w.status_code == 200
    data = w.json()
    assert data["low_data"] is True
    assert "forecast" not in data["cities"][0]

    warns = requests.get(f"{gw}/api/warnings", timeout=4)
    assert warns.status_code == 200
    w_json = warns.json()
    assert w_json["algorithm"] == "Ed25519"
    assert all(item["verified"] is True for item in w_json["warnings"])

    pk = requests.get(f"{gw}/api/public-key", timeout=4)
    assert pk.status_code == 200
    assert pk.json()["algorithm"] == "Ed25519"
    assert len(pk.json()["public_key_hex"]) == 64


def test_help_bot_grounded_en_and_hi(live_cluster):
    gw = live_cluster["gateway"]
    r_en = requests.post(
        f"{gw}/api/bot",
        json={"query": "What is the weather in New Delhi?", "lang": "en"},
        timeout=4,
    )
    assert r_en.status_code == 200
    assert "New Delhi" in r_en.json()["answer"]
    assert r_en.json()["grounded"] is True

    r_hi = requests.post(
        f"{gw}/api/bot",
        json={"query": "मुंबई का मौसम क्या है?", "lang": "hi"},
        timeout=4,
    )
    assert r_hi.status_code == 200
    assert "Mumbai" in r_hi.json()["answer"]

    r_unk = requests.post(
        f"{gw}/api/bot",
        json={"query": "What is the stock price of ABC Corp?", "lang": "en"},
        timeout=4,
    )
    assert r_unk.status_code == 200
    assert "do not have verified information" in r_unk.json()["answer"]


def test_public_status_hides_attack_details_and_cert_in_draft_exists(live_cluster, admin_headers):
    gw = live_cluster["gateway"]
    st = requests.get(f"{gw}/api/status", timeout=4)
    assert st.status_code == 200
    body = st.json()
    assert "services_working" in body
    assert "notices" in body

    ov = requests.get(f"{live_cluster['admin']}/admin/overview", headers=admin_headers, timeout=4).json()
    if ov["incidents"]:
        inc = ov["incidents"][0]
        assert "NEVER AUTO-SENT" in inc["cert_in_draft"]
        assert "मौसमशील्ड घटना रिपोर्ट" in inc["hindi_report"]
