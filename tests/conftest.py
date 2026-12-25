"""Pytest fixtures: spins up all 7 MausamShield microservices in-process on isolated ports."""

import os
import shutil
import tempfile
import threading
from pathlib import Path

import pyotp
import pytest
import requests
from werkzeug.serving import make_server

from services.common.config import Settings


class _ServerThread(threading.Thread):
    def __init__(self, app, host: str, port: int) -> None:
        super().__init__(daemon=True)
        self.server = make_server(host, port, app, threaded=True)

    def run(self) -> None:
        self.server.serve_forever()

    def shutdown(self) -> None:
        self.server.shutdown()


@pytest.fixture(scope="session")
def live_cluster():
    tmp_root = Path(tempfile.mkdtemp(prefix="mausam_test_"))
    Settings.PRIVATE_DB_PATH = tmp_root / "private" / "mausam_private.db"
    Settings.PUBLIC_DB_PATH = tmp_root / "public" / "mausam_public.db"
    Settings.PRIVATE_RADAR_DIR = tmp_root / "private" / "radar"
    Settings.PUBLIC_RADAR_DIR = tmp_root / "public" / "radar"
    Settings.BACKUP_DIR = tmp_root / "backups"
    Settings.APPEND_ONLY_BACKUP_DIR = tmp_root / "append_only_backups"
    Settings.EVIDENCE_DIR = tmp_root / "evidence"
    Settings.QUARANTINE_DIR = tmp_root / "quarantine"
    Settings.UPLOAD_DIR = tmp_root / "uploads"

    Settings.DATA_SERVICE_URL = "http://127.0.0.1:15001"
    Settings.API_MAIN_URL = "http://127.0.0.1:15002"
    Settings.API_STANDBY_URL = "http://127.0.0.1:15003"
    Settings.ADMIN_API_URL = "http://127.0.0.1:15004"
    Settings.MONITOR_URL = "http://127.0.0.1:15005"
    Settings.BACKUP_URL = "http://127.0.0.1:15006"
    Settings.GATEWAY_URL = "http://127.0.0.1:18080"

    from services.common.db import init_db
    from services.backup.app import create_verified_backup
    from services.data_service.app import app as data_app
    from services.api_service.app import create_app as create_api_app
    from services.backup.app import app as backup_app
    from services.monitor.app import app as monitor_app
    from services.admin_api.app import app as admin_app
    from gateway.local_gateway import app as gateway_app

    init_db()
    create_verified_backup("test_initial")

    servers = [
        _ServerThread(data_app, "127.0.0.1", 15001),
        _ServerThread(create_api_app("api-main"), "127.0.0.1", 15002),
        _ServerThread(create_api_app("api-standby"), "127.0.0.1", 15003),
        _ServerThread(admin_app, "127.0.0.1", 15004),
        _ServerThread(monitor_app, "127.0.0.1", 15005),
        _ServerThread(backup_app, "127.0.0.1", 15006),
        _ServerThread(gateway_app, "127.0.0.1", 18080),
    ]
    for s in servers:
        s.start()

    yield {
        "gateway": Settings.GATEWAY_URL,
        "admin": Settings.ADMIN_API_URL,
        "monitor": Settings.MONITOR_URL,
        "backup": Settings.BACKUP_URL,
        "data": Settings.DATA_SERVICE_URL,
        "tmp_root": tmp_root,
    }

    for s in servers:
        s.shutdown()
    shutil.rmtree(tmp_root, ignore_errors=True)


@pytest.fixture()
def admin_headers(live_cluster):
    totp = pyotp.TOTP(Settings.ADMIN_TOTP_SECRET).now()
    r = requests.post(
        f"{live_cluster['admin']}/admin/auth/login",
        json={
            "username": Settings.ADMIN_USERNAME,
            "password": Settings.ADMIN_INITIAL_PASSWORD,
            "totp": totp,
        },
        timeout=5,
    )
    assert r.status_code == 200, r.text
    d = r.json()
    return {
        "X-Admin-Token": d["token"],
        "X-CSRF-Token": d["csrf_token"],
    }
