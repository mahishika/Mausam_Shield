"""Public Gateway & WAF Proxy (port 8080): ModSecurity-style WAF, rate limit, honeypot, failover routing."""

import os
import threading
import time
from flask import Flask, Response, jsonify, request
import requests

from services.common.config import Settings
from services.common.db import init_db, utc_now
from services.common.models import build_flow_steps, get_attack_guide, get_state, is_shield_enabled
from services.common.security import (
    GLOBAL_RATE_LIMITER,
    HONEYPOT_PATHS,
    block_ip,
    inspect_request_waf,
    is_ip_blocked,
    record_event,
)

app = Flask(__name__)

ALLOWED_PUBLIC_PREFIXES = ("/api/weather", "/api/warnings", "/api/radar/", "/api/status", "/api/subscribe", "/api/bot", "/api/public-key", "/metrics", "/health")

# Debounce automatic monitor incident escalation so floods don't spam duplicate incidents
_INCIDENT_COOLDOWN_LOCK = threading.Lock()
_LAST_ESCALATED: dict[tuple[str, str], float] = {}
_ESCALATE_COOLDOWN_S = 12.0


def _auto_escalate_to_monitor(
    attack_type: str,
    source_ip: str,
    *,
    ban_ip: bool = False,
    isolate_main: bool = False,
    details: dict | None = None,
) -> None:
    """Automatically trigger Monitor isolation, incident creation, evidence sealing & Telegram alert."""
    now = time.time()
    key = (attack_type, source_ip)
    with _INCIDENT_COOLDOWN_LOCK:
        prev = _LAST_ESCALATED.get(key, 0.0)
        if now - prev < _ESCALATE_COOLDOWN_S:
            return
        _LAST_ESCALATED[key] = now

    def _send() -> None:
        try:
            requests.post(
                f"{Settings.MONITOR_URL}/handle-incident",
                json={
                    "attack_type": attack_type,
                    "source_ip": source_ip,
                    "ban_ip": ban_ip,
                    "isolate_main": isolate_main,
                    "details": details or {},
                },
                timeout=4,
            )
        except Exception:
            pass

    threading.Thread(target=_send, daemon=True).start()


def _client_ip() -> str:
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return fwd or request.remote_addr or "127.0.0.1"


def _origin_label() -> str:
    return "simulator" if request.headers.get("X-Mausam-Simulator") == "1" else "external"


def _active_backend_url() -> str:
    active = get_state("active_api", "api-main")
    return Settings.API_STANDBY_URL if active == "api-standby" else Settings.API_MAIN_URL


def _record_gateway_event(
    threat: str,
    severity: str,
    source_ip: str,
    target: str,
    *,
    http_status: int,
    elapsed_ms: int,
    matched_rule: str = "",
    payload_preview: str = "",
    actions_taken: list[str] | None = None,
    shield_active: bool = True,
) -> None:
    origin = _origin_label()
    active_api = get_state("active_api", "api-main")
    guide = get_attack_guide(threat)
    steps = build_flow_steps(
        threat,
        origin=origin,
        source_ip=source_ip,
        target=target,
        http_status=http_status,
        actions_taken=actions_taken or [],
        active_api=active_api,
        recovery_time_ms=elapsed_ms,
        data_lost_rows=0,
        shield_active=shield_active,
    )
    record_event(
        threat,
        severity,
        source_ip=source_ip,
        target=target,
        shield_active=shield_active,
        details={
            "origin": origin,
            "method": request.method,
            "http_status": http_status,
            "elapsed_ms": elapsed_ms,
            "matched_rule": matched_rule or threat,
            "payload_preview": (payload_preview or "")[:160],
            "active_api": active_api,
            "defense_layer": guide["defense_layer"],
            "layman_what_en": guide["layman_what_en"],
            "layman_what_hi": guide["layman_what_hi"],
            "layman_how_en": guide["layman_how_en"],
            "layman_how_hi": guide["layman_how_hi"],
            "actions_taken": actions_taken or [],
            "flow_steps": steps,
        },
    )


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "gateway", "active_api": get_state("active_api", "api-main"), "time": utc_now()})


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
def proxy(path: str):
    t0 = time.perf_counter()
    full_path = f"/{path}"
    ip = _client_ip()
    shield_on = is_shield_enabled()
    qs_raw = request.query_string.decode("utf-8", errors="ignore")
    elapsed_ms = lambda: max(1, int((time.perf_counter() - t0) * 1000))

    if shield_on:
        blocked, reason = is_ip_blocked(ip)
        if blocked:
            return jsonify({"error": "Access temporarily blocked by MausamShield", "reason": reason}), 403

        if full_path.lower() in HONEYPOT_PATHS:
            block_ip(ip, reason=f"honeypot:{full_path}", duration_seconds=300)
            _record_gateway_event(
                "honeypot_triggered",
                "high",
                ip,
                full_path,
                http_status=404,
                elapsed_ms=elapsed_ms(),
                matched_rule="honeypot_decoy_path",
                payload_preview=full_path,
                actions_taken=[f"blocked_ip:{ip}"],
            )
            if _origin_label() == "external":
                _auto_escalate_to_monitor(
                    "honeypot_triggered",
                    ip,
                    ban_ip=True,
                    details={"gateway_status": 404, "origin": "external", "target": full_path},
                )
            return jsonify({"error": "Not found"}), 404

        allowed_rl, _ = GLOBAL_RATE_LIMITER.allow(ip, limit=60)
        if not allowed_rl:
            block_ip(ip, reason="rate_limit_flood", duration_seconds=120)
            _record_gateway_event(
                "flood",
                "high",
                ip,
                full_path,
                http_status=429,
                elapsed_ms=elapsed_ms(),
                matched_rule="sliding_window_rate_limit",
                payload_preview=f"{full_path}?{qs_raw}" if qs_raw else full_path,
                actions_taken=[f"blocked_ip:{ip}"],
            )
            if _origin_label() == "external":
                _auto_escalate_to_monitor(
                    "flood",
                    ip,
                    ban_ip=True,
                    details={"gateway_status": 429, "origin": "external", "target": full_path},
                )
            return jsonify({"error": "Rate limit exceeded"}), 429

        # Deny-by-default: only allow known public API routes
        if not any(full_path.startswith(p) for p in ALLOWED_PUBLIC_PREFIXES):
            _record_gateway_event(
                "denied_route",
                "medium",
                ip,
                full_path,
                http_status=404,
                elapsed_ms=elapsed_ms(),
                matched_rule="deny_by_default_route",
                payload_preview=full_path,
            )
            return jsonify({"error": "Route not allowed"}), 404

        # WAF inspection
        body_text = request.get_data(as_text=True) or ""
        redirect_param = request.args.get("next") or request.args.get("redirect") or ""
        clean, threat = inspect_request_waf(
            full_path,
            qs_raw,
            body_text,
            redirect_param,
        )
        if not clean:
            # Automatically ban non-loopback external attackers while keeping local test/UI usable
            auto_ban = ip not in {"127.0.0.1", "::1"}
            actions = [f"blocked_ip:{ip}"] if auto_ban and _origin_label() == "external" else []
            if auto_ban and _origin_label() == "external":
                block_ip(ip, reason=f"waf:{threat}", duration_seconds=300)
            _record_gateway_event(
                threat,
                "high",
                ip,
                full_path,
                http_status=403,
                elapsed_ms=elapsed_ms(),
                matched_rule=f"waf_{threat}",
                payload_preview=(f"{full_path}?{qs_raw}" if qs_raw else body_text),
                actions_taken=actions,
            )
            if _origin_label() == "external":
                _auto_escalate_to_monitor(
                    threat,
                    ip,
                    ban_ip=auto_ban,
                    details={"gateway_status": 403, "origin": "external", "target": full_path},
                )
            return jsonify({"error": f"Blocked by MausamShield WAF ({threat})"}), 403
    else:
        # When Shield is OFF (demo mode), still log suspicious probes so Admin sees what slipped past
        body_text = request.get_data(as_text=True) or ""
        redirect_param = request.args.get("next") or request.args.get("redirect") or ""
        clean, threat = inspect_request_waf(full_path, qs_raw, body_text, redirect_param)
        if not clean:
            _record_gateway_event(
                threat,
                "critical",
                ip,
                full_path,
                http_status=200,
                elapsed_ms=elapsed_ms(),
                matched_rule=f"unshielded_{threat}",
                payload_preview=(f"{full_path}?{qs_raw}" if qs_raw else body_text),
                shield_active=False,
            )

    # Forward to active backend, with automatic fallback to standby on 5xx/connection error
    active_name = get_state("active_api", "api-main")
    backends = [(active_name, _active_backend_url())]
    if Settings.API_STANDBY_URL not in [b[1] for b in backends]:
        backends.append(("api-standby", Settings.API_STANDBY_URL))

    for backend_name, backend in backends:
        try:
            resp = requests.request(
                method=request.method,
                url=f"{backend}{full_path}",
                params=request.args,
                data=request.get_data(),
                headers={k: v for k, v in request.headers if k.lower() != "host"},
                timeout=6,
            )
            if resp.status_code >= 500 and backend != Settings.API_STANDBY_URL:
                # Immediately trigger automatic isolation & failover to standby
                _auto_escalate_to_monitor(
                    "server_compromise",
                    ip,
                    isolate_main=True,
                    details={"reason": f"api-main returned HTTP {resp.status_code}", "origin": "external"},
                )
                continue
            out = Response(resp.content, status=resp.status_code, content_type=resp.headers.get("Content-Type", "application/json"))
            out.headers["X-Content-Type-Options"] = "nosniff"
            out.headers["X-Frame-Options"] = "DENY"
            out.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            out.headers["X-Mausam-Served-By"] = backend_name
            out.headers["X-Mausam-Active-Api"] = active_name
            return out
        except Exception:
            if backend_name == "api-main" and backend != Settings.API_STANDBY_URL:
                _auto_escalate_to_monitor(
                    "server_compromise",
                    ip,
                    isolate_main=True,
                    details={"reason": "api-main unreachable / crashed", "origin": "external"},
                )
            continue

    return jsonify({"error": "All public API backends unavailable"}), 503


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 8080))
    app.run(host=Settings.MAUSAM_BIND_HOST, port=port, threaded=True)
