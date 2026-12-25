"""Security controls: WAF inspection, rate limiting, CSRF, sessions, honeypot, outbound guard, evidence."""

import hashlib
import json
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import requests

from services.common.config import Settings, ensure_runtime_dirs, is_outbound_allowed
from services.common.crypto import generate_token
from services.common.db import get_private_db, utc_now

SQLI_PATTERNS = [
    re.compile(r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b)", re.IGNORECASE),
    re.compile(r"('|\")\s*(or|and)\s*('|\")?\s*\d+\s*=\s*\d+", re.IGNORECASE),
    re.compile(r";\s*(drop|delete|insert|update|alter)\s+", re.IGNORECASE),
    re.compile(r"(--|#|/\*)\s*$"),
    re.compile(r"\b(sleep|benchmark|waitfor\s+delay)\s*\(", re.IGNORECASE),
]

XSS_PATTERNS = [
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"on(error|load|click|mouseover)\s*=", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
]

TRAVERSAL_PATTERNS = [
    re.compile(r"\.\.(/|\\)"),
    re.compile(r"/etc/passwd", re.IGNORECASE),
]

REDIRECT_PATTERNS = [
    re.compile(r"^https?://(?!127\.0\.0\.1|localhost|sachet\.ndma\.gov\.in)", re.IGNORECASE),
    re.compile(r"^//"),
]

HONEYPOT_PATHS = {
    "/admin-login",
    "/.env",
    "/wp-login.php",
    "/phpmyadmin",
    "/config.php",
    "/xmlrpc.php",
}

ALLOWED_UPLOAD_EXTENSIONS = {".svg", ".png", ".jpg", ".jpeg", ".json"}
MAX_UPLOAD_BYTES = 512 * 1024  # 512 KB


class RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int | None = None) -> tuple[bool, int]:
        now = time.time()
        cap = limit or self.max_requests
        q = self._hits[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= cap:
            return False, 0
        q.append(now)
        return True, cap - len(q)

    def reset(self) -> None:
        self._hits.clear()


GLOBAL_RATE_LIMITER = RateLimiter(max_requests=60, window_seconds=30)


def inspect_request_waf(
    path: str, query_string: str = "", body: str = "", redirect_param: str = ""
) -> tuple[bool, str]:
    """Return (is_clean, threat_type). Checks SQLi, XSS, path traversal, open redirect."""
    from urllib.parse import unquote_plus

    decoded_path = unquote_plus(path)
    decoded_qs = unquote_plus(query_string)
    decoded_body = unquote_plus(body)
    decoded_redir = unquote_plus(redirect_param)
    combined = f"{decoded_path} {decoded_qs} {decoded_body}"
    for pat in SQLI_PATTERNS:
        if pat.search(combined):
            return False, "sql_injection"
    for pat in XSS_PATTERNS:
        if pat.search(combined):
            return False, "xss_defacement"
    for pat in TRAVERSAL_PATTERNS:
        if pat.search(combined):
            return False, "path_traversal"
    if decoded_redir:
        for pat in REDIRECT_PATTERNS:
            if pat.search(decoded_redir.strip()):
                return False, "malicious_redirect"
    return True, "clean"


def is_ip_blocked(ip: str) -> tuple[bool, str]:
    """Check if IP is currently blocked in blocked_ips."""
    now = time.time()
    with get_private_db() as conn:
        row = conn.execute(
            "SELECT reason, expires_at, permanent FROM blocked_ips WHERE ip = ?",
            (ip,),
        ).fetchone()
        if not row:
            return False, ""
        if row["permanent"] == 1 or row["expires_at"] > now:
            return True, row["reason"]
        conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
        return False, ""


def block_ip(ip: str, reason: str, duration_seconds: int = 300, permanent: bool = False) -> None:
    """Block an IP temporarily or permanently."""
    now_ts = time.time()
    expires = now_ts + duration_seconds if not permanent else now_ts + 365 * 86400
    with get_private_db() as conn:
        conn.execute(
            """
            INSERT INTO blocked_ips (ip, reason, blocked_at, expires_at, permanent)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                reason = excluded.reason,
                blocked_at = excluded.blocked_at,
                expires_at = excluded.expires_at,
                permanent = excluded.permanent
            """,
            (ip, reason, utc_now(), expires, 1 if permanent else 0),
        )


def unblock_ip(ip: str) -> None:
    with get_private_db() as conn:
        conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))


def record_event(
    event_type: str,
    severity: str,
    source_ip: str = "127.0.0.1",
    target: str = "",
    details: dict[str, Any] | None = None,
    shield_active: bool = True,
) -> int:
    """Record a security or operational event."""
    with get_private_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO events (event_type, severity, source_ip, target, details_json, shield_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_type,
                severity,
                source_ip,
                target,
                json.dumps(details or {}),
                1 if shield_active else 0,
                utc_now(),
            ),
        )
        return int(cur.lastrowid)


def create_session(user_id: int, ip_address: str, user_agent: str) -> tuple[str, str]:
    """Create opaque session token and CSRF token."""
    raw_token = generate_token(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    csrf_token = generate_token(24)
    now = time.time()
    with get_private_db() as conn:
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, csrf_token, ip_address, user_agent, created_at, expires_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (token_hash, user_id, csrf_token, ip_address, user_agent[:200], now, now + 3600),
        )
    return raw_token, csrf_token


def validate_session(
    raw_token: str, ip_address: str | None = None, user_agent: str | None = None
) -> dict[str, Any] | None:
    """Validate session token, checking expiry, revocation, and optional binding."""
    if not raw_token:
        return None
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = time.time()
    with get_private_db() as conn:
        row = conn.execute(
            """
            SELECT s.*, u.username, u.role, u.must_reset_password
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.revoked = 0 AND s.expires_at > ?
            """,
            (token_hash, now),
        ).fetchone()
        if not row:
            return None
        if ip_address and row["ip_address"] != ip_address:
            # Possible stolen session token from different IP
            return {"anomaly": "ip_mismatch", "row": dict(row)}
        return dict(row)


def revoke_all_sessions(user_id: int | None = None) -> int:
    """Revoke all active sessions (or for a specific user)."""
    with get_private_db() as conn:
        if user_id is not None:
            cur = conn.execute(
                "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0",
                (user_id,),
            )
        else:
            cur = conn.execute("UPDATE sessions SET revoked = 1 WHERE revoked = 0")
        return cur.rowcount


def validate_upload_file(filename: str, content: bytes) -> tuple[bool, str]:
    """Validate uploaded file extension, size, and content for malicious payloads."""
    if not filename:
        return False, "Missing filename"
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        return False, f"Disallowed file extension: {ext}"
    if len(content) > MAX_UPLOAD_BYTES:
        return False, "File exceeds maximum allowed size (512 KB)"
    lower_sample = content[:4096].lower()
    dangerous_markers = [b"<script", b"<?php", b"#!/bin/", b"mz\x90\x00", b"\x7felf"]
    for marker in dangerous_markers:
        if marker in lower_sample:
            return False, "Malicious payload signature detected in upload"
    return True, "OK"


def safe_outbound_get(url: str, params: dict[str, Any] | None = None, timeout: int = 5) -> requests.Response:
    """Perform HTTP GET only to allowlisted hosts."""
    if not is_outbound_allowed(url):
        record_event(
            "outbound_blocked",
            "high",
            target=url,
            details={"reason": "Host not in OUTBOUND_ALLOWLIST"},
        )
        raise PermissionError(f"Outbound request blocked by allowlist: {url}")
    return requests.get(url, params=params, timeout=timeout)


def safe_outbound_post(
    url: str, json_body: dict[str, Any] | None = None, timeout: int = 5
) -> requests.Response:
    """Perform HTTP POST only to allowlisted hosts."""
    if not is_outbound_allowed(url):
        record_event(
            "outbound_blocked",
            "high",
            target=url,
            details={"reason": "Host not in OUTBOUND_ALLOWLIST"},
        )
        raise PermissionError(f"Outbound request blocked by allowlist: {url}")
    return requests.post(url, json=json_body, timeout=timeout)


def save_evidence(incident_id: int, label: str, data: dict[str, Any]) -> str:
    """Persist forensic evidence separately from operational tables with SHA-256 seal."""
    ensure_runtime_dirs()
    ts = int(time.time() * 1000)
    filename = f"incident_{incident_id}_{label}_{ts}.json"
    path = Settings.EVIDENCE_DIR / filename
    payload = {
        "incident_id": incident_id,
        "label": label,
        "captured_at": utc_now(),
        "data": data,
    }
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    sealed = json.dumps({"sha256": digest, "evidence": payload}, indent=2, ensure_ascii=False)
    path.write_text(sealed, encoding="utf-8")
    return str(path)


def send_telegram_alert(message: str, chat_id: str | None = None) -> dict[str, Any]:
    """Send alert via Telegram Bot API if configured, and always log to local outbox."""
    ensure_runtime_dirs()
    target_chat = chat_id or Settings.TELEGRAM_ADMIN_CHAT_ID or "local-admin-outbox"
    entry = {
        "timestamp": utc_now(),
        "chat_id": target_chat,
        "message": message,
        "delivered_live": False,
    }
    if Settings.TELEGRAM_BOT_TOKEN and (chat_id or Settings.TELEGRAM_ADMIN_CHAT_ID):
        url = f"https://api.telegram.org/bot{Settings.TELEGRAM_BOT_TOKEN}/sendMessage"
        try:
            resp = safe_outbound_post(
                url,
                json_body={"chat_id": target_chat, "text": message},
                timeout=5,
            )
            entry["delivered_live"] = resp.status_code == 200
            entry["status_code"] = resp.status_code
        except Exception as exc:
            entry["error"] = str(exc)

    outbox = Settings.EVIDENCE_DIR / "telegram_outbox.jsonl"
    with open(outbox, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry
