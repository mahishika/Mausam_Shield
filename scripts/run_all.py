"""One-command native orchestrator for MausamShield (local dev/demo mode)."""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import requests

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from services.common.db import init_db
from services.backup.app import create_verified_backup


def wait_for_health(url: str, name: str, timeout_s: int = 20) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            r = requests.get(f"{url}/health", timeout=1.5)
            if r.status_code == 200:
                print(f"  [OK] {name} ready at {url}")
                return True
        except Exception:
            pass
        time.sleep(0.4)
    print(f"  [WARN] {name} did not become ready within {timeout_s}s")
    return False


def main() -> int:
    print("[MausamShield] Initializing database & verified initial backup...")
    init_db()
    create_verified_backup("startup")

    env = os.environ.copy()
    env["PYTHONPATH"] = str(BASE_DIR)

    services = [
        ("data-service", [sys.executable, "-m", "services.data_service.app"], {"PORT": "5001"}),
        ("api-main", [sys.executable, "-m", "services.api_service.app"], {"PORT": "5002", "SERVICE_ROLE": "api-main"}),
        ("api-standby", [sys.executable, "-m", "services.api_service.app"], {"PORT": "5003", "SERVICE_ROLE": "api-standby"}),
        ("backup", [sys.executable, "-m", "services.backup.app"], {"PORT": "5006"}),
        ("monitor", [sys.executable, "-m", "services.monitor.app"], {"PORT": "5005"}),
        ("admin-api", [sys.executable, "-m", "services.admin_api.app"], {"PORT": "5004"}),
        ("gateway", [sys.executable, "-m", "gateway.local_gateway"], {"PORT": "8080"}),
    ]

    procs: list[tuple[str, list[str], dict[str, str], subprocess.Popen]] = []
    try:
        for name, cmd, extra_env in services:
            svc_env = env.copy()
            svc_env.update(extra_env)
            p = subprocess.Popen(cmd, cwd=str(BASE_DIR), env=svc_env)
            procs.append((name, cmd, extra_env, p))
            time.sleep(0.25)

        # Start Vite frontend if node_modules exists
        frontend_dir = BASE_DIR / "frontend"
        if (frontend_dir / "node_modules").exists():
            npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
            p_fe = subprocess.Popen([npm_cmd, "run", "dev"], cwd=str(frontend_dir), env=env)
            procs.append(("frontend", [npm_cmd, "run", "dev"], {}, p_fe))

        wait_for_health("http://127.0.0.1:5001", "data-service")
        wait_for_health("http://127.0.0.1:5002", "api-main")
        wait_for_health("http://127.0.0.1:5003", "api-standby")
        wait_for_health("http://127.0.0.1:5006", "backup")
        wait_for_health("http://127.0.0.1:5005", "monitor")
        wait_for_health("http://127.0.0.1:5004", "admin-api")
        wait_for_health("http://127.0.0.1:8080", "gateway")

        print("\nMausamShield is running!")
        print("  Public UI (Vite):  http://127.0.0.1:5173")
        print("  Public Gateway:    http://127.0.0.1:8080/api/weather")
        print("  Local Admin API:   http://127.0.0.1:5004/health")
        print("Press Ctrl+C to stop all services.\n")

        while True:
            time.sleep(2)
            for idx, (name, cmd, extra_env, p) in enumerate(procs):
                if p.poll() is not None and name != "frontend":
                    print(f"  [WARN] {name} exited with code {p.returncode}; restarting...")
                    svc_env = env.copy()
                    svc_env.update(extra_env)
                    new_p = subprocess.Popen(
                        cmd,
                        cwd=str(BASE_DIR),
                        env=svc_env,
                    )
                    procs[idx] = (name, cmd, extra_env, new_p)
    except KeyboardInterrupt:
        print("\n[MausamShield] Shutting down services...")
    finally:
        for _, _, _, p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        for _, _, _, p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
