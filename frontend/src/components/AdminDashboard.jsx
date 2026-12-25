import React, { useEffect, useRef, useState } from 'react'
import AttackFlowVisualizer from './AttackFlowVisualizer'
import ExternalAttackTester from './ExternalAttackTester'
import { formatIST, formatRelativeTime, formatShortClock } from '../utils/time'

const SIMULATOR_GROUPS = [
  {
    title: 'Blocked at Front Door (Gateway / Policy)',
    badge: 'PREVENTED',
    badgeCls: 'bg-emerald-100 text-emerald-900 border-emerald-300',
    items: [
      { id: 'sql_injection', label: 'SQL Injection', hint: "Fake DB query blocked (403)" },
      { id: 'malicious_redirect', label: 'Malicious Redirect', hint: 'Phishing link blocked (403)' },
      { id: 'flood', label: 'HTTP Flood', hint: 'Rate limit & IP ban (429)' },
      { id: 'brute_force', label: 'Brute Force', hint: '5 fails → account lockout' },
      { id: 'weak_password', label: 'Weak Password', hint: 'Policy rejects password123' },
      { id: 'malicious_upload', label: 'Malicious Upload', hint: 'Blocks PHP webshell file' },
    ],
  },
  {
    title: 'Integrity & Self-Healing (Auto-Restore)',
    badge: 'AUTO-HEAL',
    badgeCls: 'bg-sky-100 text-sky-900 border-sky-300',
    items: [
      { id: 'defacement', label: 'Defacement', hint: 'Alters radar → SHA-256 restore' },
      { id: 'data_tampering', label: 'Data Tampering', hint: 'Fake 99.9°C → signed restore' },
      { id: 'bad_dependency', label: 'Bad Dependency', hint: 'Flags vulnerable CVE pkg' },
    ],
  },
  {
    title: 'Failover, Isolation & Unknown Threat',
    badge: 'RESILIENCE',
    badgeCls: 'bg-amber-100 text-amber-900 border-amber-300',
    items: [
      { id: 'server_compromise', label: 'Server Compromise', hint: 'api-main isolated → standby' },
      { id: 'stolen_credentials', label: 'Stolen Credentials', hint: 'Revokes sessions & rotates key' },
      { id: 'unknown_anomaly', label: 'Unknown Anomaly', hint: 'Isolates, awaits human review' },
    ],
  },
]

export default function AdminDashboard({
  auth,
  setAuth,
  onRefreshPublic,
  onSwitchToUser,
}) {
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('Mausam@Shield#2026!')
  const [totp, setTotp] = useState('')
  const [loginError, setLoginError] = useState('')
  const [sessionRevokedNotice, setSessionRevokedNotice] = useState(false)
  const [overview, setOverview] = useState(null)
  const [simResult, setSimResult] = useState(null)
  const [activeFlow, setActiveFlow] = useState(null)
  const [externalToast, setExternalToast] = useState(null)
  const [opMessage, setOpMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [livePolling, setLivePolling] = useState(true)
  const [lastPollAt, setLastPollAt] = useState('')
  const lastExtEventIdRef = useRef(null)

  async function fetchDemoTotp() {
    setLoginError('')
    try {
      const r = await fetch('/admin/auth/demo-totp')
      const d = await r.json()
      if (d.totp) setTotp(d.totp)
      else setLoginError(d.error || 'Demo TOTP unavailable')
    } catch {
      setLoginError('Unable to reach local admin-api')
    }
  }

  async function handleLogin(e) {
    e.preventDefault()
    setLoginError('')
    try {
      const r = await fetch('/admin/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, totp }),
      })
      const d = await r.json()
      if (!r.ok) {
        setLoginError(d.error || 'Login failed')
        return
      }
      setSessionRevokedNotice(false)
      setAuth({ token: d.token, csrf: d.csrf_token, username: d.username })
    } catch {
      setLoginError('Admin API unreachable (must run locally)')
    }
  }

  async function handleLogout() {
    if (auth) {
      try {
        await fetch('/admin/auth/logout', {
          method: 'POST',
          headers: {
            'X-Admin-Token': auth.token,
            'X-CSRF-Token': auth.csrf,
          },
        })
      } catch {
        // ignore network error on logout
      }
    }
    setAuth(null)
    setOverview(null)
    setActiveFlow(null)
    setSimResult(null)
    setTotp('')
  }

  async function loadOverview(currentAuth = auth, isBackground = false) {
    if (!currentAuth) return
    try {
      const r = await fetch('/admin/overview', {
        headers: { 'X-Admin-Token': currentAuth.token },
      })
      if (r.status === 401 || r.status === 403) {
        setSessionRevokedNotice(true)
        setAuth(null)
        return
      }
      if (!r.ok) return
      const data = await r.json()
      setOverview(data)
      setLastPollAt(new Date().toISOString())

      // Detect newly arrived REAL EXTERNAL attack (e.g., from terminal curl / browser)
      const ext = data.last_external_event
      if (ext && ext.event_id) {
        if (lastExtEventIdRef.current === null) {
          lastExtEventIdRef.current = ext.event_id
          // Show most recent flow on initial load if none selected
          setActiveFlow((prev) => prev || data.recent_flows?.[0] || null)
        } else if (ext.event_id > lastExtEventIdRef.current) {
          lastExtEventIdRef.current = ext.event_id
          setActiveFlow(ext)
          setExternalToast(ext)
          if (onRefreshPublic) onRefreshPublic()
          setTimeout(() => setExternalToast((t) => (t?.event_id === ext.event_id ? null : t)), 7000)
        }
      } else if (!isBackground && data.recent_flows?.length) {
        setActiveFlow((prev) => prev || data.recent_flows[0])
      }
    } catch {
      // ignore transient polling error
    }
  }

  useEffect(() => {
    if (!auth) return
    loadOverview(auth, false)
    if (!livePolling) return
    const timer = setInterval(() => loadOverview(auth, true), 2500)
    return () => clearInterval(timer)
  }, [auth, livePolling])

  async function adminPost(path, body = {}) {
    setBusy(true)
    setOpMessage('')
    try {
      const r = await fetch(path, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Admin-Token': auth.token,
          'X-CSRF-Token': auth.csrf,
        },
        body: JSON.stringify(body),
      })
      const d = await r.json()
      if (r.status === 401) {
        setSessionRevokedNotice(true)
        setAuth(null)
        return { ok: false, data: d }
      }
      if (d.session_revoked) {
        // Stolen credentials simulation intentionally killed all sessions!
        setActiveFlow({
          event_id: `sim-stolen-${Date.now()}`,
          attack_type: 'stolen_credentials',
          origin: 'simulator',
          source_ip: '198.51.100.42',
          created_at: new Date().toISOString(),
          shield_active: true,
          flow_steps: d.flow_steps || [],
          plain_guide: d.plain_guide,
        })
        setSessionRevokedNotice(true)
        setAuth(null)
        if (onRefreshPublic) onRefreshPublic()
        return { ok: true, data: d }
      }
      await loadOverview()
      if (onRefreshPublic) onRefreshPublic()
      return { ok: r.ok, data: d }
    } finally {
      setBusy(false)
    }
  }

  async function runSimulation(attackType) {
    const res = await adminPost('/admin/simulate', { attack_type: attackType })
    if (!res.data) return
    setSimResult(res.data)
    if (res.data.flow_steps?.length) {
      setActiveFlow({
        event_id: `sim-${Date.now()}`,
        attack_type: attackType,
        origin: 'simulator',
        source_ip: attackType === 'flood' ? '203.0.113.77' : attackType === 'unknown_anomaly' ? '198.51.100.99' : '203.0.113.55',
        created_at: new Date().toISOString(),
        shield_active: res.data.shield_on !== false,
        http_status: res.data.gateway_status || res.data.last_status,
        flow_steps: res.data.flow_steps,
        plain_guide: res.data.plain_guide,
        actions_taken: res.data.incident?.actions_taken || [],
      })
    }
    const label = res.data.plain_guide?.label_en || attackType
    setOpMessage(
      `Executed ${label}. Scroll up to watch the animated defense flow & layman explanation.`
    )
  }

  async function handleSyncLive() {
    const res = await adminPost('/admin/sync-live', {})
    if (res.ok) {
      const count = res.data.weather?.updated?.length || 0
      setOpMessage(`Live Open-Meteo sync updated ${count} cities & refreshed citizen freshness timestamp.`)
    }
  }

  if (!auth) {
    return (
      <div className="max-w-md mx-auto bg-white border border-slate-300 rounded-xl p-6 shadow-sm space-y-4">
        {sessionRevokedNotice && (
          <div className="rounded-lg border border-amber-400 bg-amber-50 p-3 text-xs text-amber-950">
            <div className="font-bold uppercase tracking-wide">
              Session Revoked for Your Protection
            </div>
            <p className="mt-1">
              MausamShield revoked all active admin sessions &amp; rotated Ed25519 keys (e.g., after a Stolen Credentials response). Sign in again with a fresh TOTP code to inspect the contained incident.
            </p>
          </div>
        )}
        <div>
          <h2 className="text-base font-bold text-[#0B3D91] border-b border-slate-200 pb-2">
            Local-Only Admin &amp; Operations Login
          </h2>
          <p className="text-xs text-slate-600 mt-2">
            Protected by PBKDF2-SHA256 password hashing, RFC 6238 TOTP, account lockout,
            local-only network binding (<code>127.0.0.1:5004</code>), and CSRF tokens.
          </p>
        </div>
        <form onSubmit={handleLogin} className="space-y-3 text-sm">
          <div>
            <label className="block text-xs font-semibold text-slate-700">Username</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full border border-slate-300 rounded-lg px-3 py-2 mt-1 focus:outline-none focus:ring-2 focus:ring-[#0B3D91]"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-700">Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full border border-slate-300 rounded-lg px-3 py-2 mt-1 focus:outline-none focus:ring-2 focus:ring-[#0B3D91]"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-700">6-Digit TOTP Code</label>
            <div className="flex gap-2 mt-1">
              <input
                type="text"
                value={totp}
                onChange={(e) => setTotp(e.target.value)}
                placeholder="123456"
                className="flex-1 border border-slate-300 rounded-lg px-3 py-2 font-mono focus:outline-none focus:ring-2 focus:ring-[#0B3D91]"
              />
              <button
                type="button"
                onClick={fetchDemoTotp}
                className="px-3 py-2 bg-slate-100 border border-slate-300 text-slate-800 text-xs font-semibold rounded-lg hover:bg-slate-200 cursor-pointer"
              >
                Get Demo TOTP
              </button>
            </div>
          </div>
          {loginError && (
            <div className="text-xs text-red-700 font-semibold bg-red-50 border border-red-200 rounded px-3 py-2">
              {loginError}
            </div>
          )}
          <button
            type="submit"
            className="w-full py-2.5 bg-[#0B3D91] text-white font-semibold rounded-lg hover:bg-blue-900 cursor-pointer shadow-xs"
          >
            Sign In to Admin Operations
          </button>
        </form>
      </div>
    )
  }

  const shieldOn = overview?.state?.shield_enabled !== 'false'
  const activeApi = overview?.state?.active_api || 'api-main'
  const healthEntries = Object.entries(overview?.services_health || {})
  const healthyCount = healthEntries.filter(([, info]) => info.ok).length
  const incidents = overview?.incidents || []
  const meanRto = incidents.length
    ? Math.round(incidents.reduce((a, b) => a + (b.recovery_time_ms || 0), 0) / incidents.length)
    : 0
  const recentFlows = overview?.recent_flows || []
  const blockedIps = overview?.blocked_ips || []
  const localhostBlocked = blockedIps.some((b) => b.ip === '127.0.0.1')
  const telegramOutbox = overview?.telegram_outbox || []

  return (
    <div className="space-y-4">
      {/* Real-time External Attack Toast */}
      {externalToast && (
        <div className="ms-fade-up rounded-xl border-2 border-red-500 bg-red-950 text-white px-4 py-3 shadow-lg flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-3">
            <span className="w-3 h-3 rounded-full bg-red-400 animate-ping" />
            <div className="text-xs">
              <div className="font-bold uppercase tracking-wide text-red-200">
                New External Attack Caught Live!
              </div>
              <div className="text-sm font-bold">
                {externalToast.plain_guide?.label_en || externalToast.attack_type}{' '}
                <span className="font-mono text-xs text-red-200 font-normal">
                  from {externalToast.source_ip} → {externalToast.target}
                </span>
              </div>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-emerald-500 text-slate-950 text-xs font-extrabold">
            {externalToast.shield_active ? `BLOCKED ${externalToast.http_status || ''}` : 'LOGGED (SHIELD OFF)'}
          </span>
        </div>
      )}

      {/* Localhost blocked warning (helpful during terminal demos) */}
      {localhostBlocked && (
        <div className="rounded-xl border border-amber-400 bg-amber-50 px-4 py-3 text-xs text-amber-950 flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong>Heads up:</strong> <code>127.0.0.1</code> was temporarily blocked by a honeypot/flood test, so local browser requests to the Gateway will see 403 until unblocked.
          </div>
          <button
            type="button"
            onClick={() => adminPost('/admin/unblock-ip', { ip: '127.0.0.1' })}
            className="px-3 py-1.5 rounded-lg bg-amber-600 text-white font-bold hover:bg-amber-700 cursor-pointer"
          >
            Unblock 127.0.0.1 Now
          </button>
        </div>
      )}

      {/* Top Operations Header Bar */}
      <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-bold text-[#0B3D91]">
                MausamShield Command Center
              </h2>
              <button
                type="button"
                onClick={() => setLivePolling((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-bold border cursor-pointer ${
                  livePolling
                    ? 'bg-emerald-50 border-emerald-300 text-emerald-800'
                    : 'bg-slate-100 border-slate-300 text-slate-600'
                }`}
                title="Auto-polls every 2.5s so external terminal attacks appear immediately"
              >
                <span className={`w-2 h-2 rounded-full ${livePolling ? 'bg-emerald-500 animate-pulse' : 'bg-slate-400'}`} />
                {livePolling ? 'LIVE SYNC (2.5s)' : 'PAUSED'}
              </button>
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-sky-50 border border-sky-300 text-sky-900">
                AUTO-ISOLATE &amp; SELF-HEAL (4s): ON
              </span>
            </div>
            <p className="text-xs text-slate-600 mt-0.5">
              Active API:{' '}
              <strong className={activeApi === 'api-standby' ? 'text-amber-700' : 'text-emerald-700'}>
                {activeApi}
              </strong>{' '}
              | Public Notice: <strong className="uppercase">{overview?.state?.public_notice_stage || 'normal'}</strong>{' '}
              | Key: <strong className="font-mono">{overview?.state?.ed25519_fingerprint || '—'}</strong>{' '}
              {lastPollAt && (
                <span className="text-slate-400 ml-1">
                  · Polled {formatShortClock(lastPollAt)}
                </span>
              )}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={handleSyncLive}
              className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#0B3D91] text-white hover:bg-blue-900 cursor-pointer disabled:opacity-50"
            >
              Sync Live Weather
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => adminPost('/admin/shield', { enabled: !shieldOn })}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold cursor-pointer ${
                shieldOn
                  ? 'bg-emerald-700 text-white hover:bg-emerald-800'
                  : 'bg-red-700 text-white hover:bg-red-800'
              }`}
            >
              Shield: {shieldOn ? 'ON' : 'OFF (Demo)'}
            </button>
            <button
              type="button"
              onClick={() => loadOverview()}
              className="px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-300 bg-slate-100 hover:bg-slate-200 cursor-pointer"
            >
              Refresh
            </button>
            <button
              type="button"
              onClick={handleLogout}
              className="px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 cursor-pointer"
            >
              Logout
            </button>
          </div>
        </div>

        {opMessage && (
          <div className="mt-3 text-xs font-semibold text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2">
            {opMessage}
          </div>
        )}

        {/* KPI Cards + Service Health Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mt-3 text-xs">
          <div className="border border-slate-200 rounded-lg p-3 bg-slate-50">
            <div className="text-slate-500 uppercase font-semibold text-[10px]">Services Healthy</div>
            <div className="text-xl font-bold text-slate-900 tabular-nums mt-0.5">
              {healthyCount} / {healthEntries.length || 6}
            </div>
          </div>
          <div className="border border-slate-200 rounded-lg p-3 bg-slate-50">
            <div className="text-slate-500 uppercase font-semibold text-[10px]">Mean Recovery (RTO)</div>
            <div className="text-xl font-bold text-[#0B3D91] tabular-nums mt-0.5">{meanRto} ms</div>
          </div>
          <div className="border border-slate-200 rounded-lg p-3 bg-slate-50">
            <div className="text-slate-500 uppercase font-semibold text-[10px]">Blocked IPs</div>
            <div className="text-xl font-bold text-slate-900 tabular-nums mt-0.5">
              {blockedIps.length}
            </div>
          </div>
          <div className="border border-slate-200 rounded-lg p-3 bg-slate-50">
            <div className="text-slate-500 uppercase font-semibold text-[10px]">Verified Backups</div>
            <div className="text-xl font-bold text-emerald-700 tabular-nums mt-0.5">
              {(overview?.backups || []).length}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 mt-3 text-xs">
          {healthEntries.map(([name, info]) => (
            <div
              key={name}
              className={`border rounded-lg p-2 flex items-center justify-between ${
                info.ok
                  ? 'border-emerald-300 bg-emerald-50'
                  : 'border-red-300 bg-red-50'
              }`}
            >
              <span className="font-bold text-slate-900 truncate">{name}</span>
              <span
                className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${
                  info.ok ? 'bg-emerald-200/80 text-emerald-950' : 'bg-red-200 text-red-950'
                }`}
              >
                {info.ok ? 'UP' : info.code || 'DOWN'}
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* CENTERPIECE: Animated Live Attack-to-Defense Flow Visualizer */}
      <AttackFlowVisualizer
        activeFlow={activeFlow}
        activeApi={activeApi}
        shieldOn={shieldOn}
        servicesHealth={overview?.services_health || {}}
        onSwitchToUser={onSwitchToUser}
        onClearFlow={() => setActiveFlow(null)}
      />

      {/* Copy-Paste External Attack Tester for Live Video Demo */}
      <ExternalAttackTester />

      {/* Categorized Attack Simulator */}
      {overview?.simulator_enabled && (
        <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
            <div>
              <h3 className="text-sm font-bold text-[#B45309] uppercase tracking-wide">
                Controlled Attack Simulator (Local Demo Only)
              </h3>
              <p className="text-xs text-slate-600">
                Click any scenario to run a real defense flow and watch the animated diagram above explain <strong>when, what, and how</strong> in plain language.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
            {SIMULATOR_GROUPS.map((grp) => (
              <div key={grp.title} className="border border-slate-200 rounded-lg p-3 bg-slate-50 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-bold text-slate-800">{grp.title}</span>
                  <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border ${grp.badgeCls}`}>
                    {grp.badge}
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-1.5">
                  {grp.items.map((atk) => (
                    <button
                      key={atk.id}
                      type="button"
                      disabled={busy}
                      onClick={() => runSimulation(atk.id)}
                      className="text-left px-2.5 py-2 rounded-lg border border-slate-300 bg-white hover:bg-amber-50 hover:border-amber-500 transition-colors cursor-pointer disabled:opacity-50"
                    >
                      <div className="text-xs font-bold text-slate-900">{atk.label}</div>
                      <div className="text-[10px] text-slate-500 leading-tight mt-0.5">{atk.hint}</div>
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>

          {simResult && (
            <details className="text-xs border border-slate-200 rounded-lg bg-slate-50 p-2">
              <summary className="cursor-pointer font-semibold text-slate-600">
                Inspect Raw Technical Response (JSON)
              </summary>
              <pre className="mt-2 p-3 bg-slate-900 text-slate-100 text-[11px] rounded overflow-x-auto">
                {JSON.stringify(simResult, null, 2)}
              </pre>
            </details>
          )}
        </section>
      )}

      {/* Incidents, Root Cause, Approval, Replay, Hindi & CERT-In Draft */}
      <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
        <h3 className="text-sm font-bold text-[#0B3D91] uppercase tracking-wide border-b border-slate-200 pb-2 mb-3">
          Incidents, Root Cause &amp; Admin Approvals ({incidents.length})
        </h3>
        {incidents.length === 0 ? (
          <p className="text-xs text-slate-500">
            No incidents yet. Trigger any attack above or run an external curl command to watch one appear here.
          </p>
        ) : (
          <div className="space-y-3">
            {incidents.map((inc) => {
              const guide = overview?.attack_guide?.[inc.attack_type]
              return (
                <div
                  key={inc.id}
                  className="border border-slate-300 rounded-lg p-3 bg-slate-50 text-xs space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-bold text-sm text-slate-900">
                        MS-INC-{String(inc.id).padStart(4, '0')}: {inc.title}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        Detected {formatIST(inc.started_at)} ({formatRelativeTime(inc.started_at)})
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <span
                        className={`px-2 py-0.5 rounded-full font-bold uppercase text-[10px] ${
                          inc.status === 'resolved'
                            ? 'bg-emerald-100 text-emerald-900'
                            : inc.status === 'awaiting_admin_investigation'
                            ? 'bg-red-100 text-red-900'
                            : 'bg-amber-100 text-amber-900'
                        }`}
                      >
                        {inc.status.replace(/_/g, ' ')}
                      </span>
                      <span className="px-2 py-0.5 rounded-full bg-blue-100 text-blue-900 font-semibold text-[10px]">
                        RTO: {inc.recovery_time_ms} ms
                      </span>
                      <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-900 font-semibold text-[10px]">
                        Lost: {inc.data_lost_rows >= 0 ? `${inc.data_lost_rows} rows` : 'Unverified'}
                      </span>
                    </div>
                  </div>

                  {guide && (
                    <div className="rounded bg-white border border-slate-200 px-3 py-2 text-[11px] text-slate-700">
                      <strong className="text-[#0B3D91]">In plain words:</strong> {guide.layman_how_en}
                    </div>
                  )}

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2 bg-white border border-slate-200 rounded p-2 text-[11px]">
                    <div><strong>How:</strong> {inc.root_cause_how}</div>
                    <div><strong>Where:</strong> {inc.root_cause_where}</div>
                    <div><strong>Why:</strong> {inc.root_cause_why}</div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {!inc.fix_applied && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          adminPost(`/admin/incidents/${inc.id}/approve-fix`, {
                            admin_verified_cause: inc.is_unknown_cause ? 'Admin verified anomaly cause' : undefined,
                          })
                        }
                        className="px-3 py-1.5 bg-[#0B3D91] text-white font-semibold rounded-lg hover:bg-blue-900 cursor-pointer"
                      >
                        Approve &amp; Apply Fix
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => adminPost(`/admin/incidents/${inc.id}/replay`, {})}
                      className="px-3 py-1.5 border border-slate-400 bg-white font-semibold rounded-lg hover:bg-slate-100 cursor-pointer"
                    >
                      Replay Regression Test
                    </button>
                    {!inc.data_exposure_approved && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => adminPost(`/admin/incidents/${inc.id}/approve-exposure`, {})}
                        className="px-3 py-1.5 border border-amber-500 bg-amber-50 text-amber-900 font-semibold rounded-lg hover:bg-amber-100 cursor-pointer"
                      >
                        Approve Exposure Notice
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => navigator.clipboard?.writeText(inc.cert_in_draft || '')}
                      className="px-3 py-1.5 border border-slate-300 bg-white font-semibold rounded-lg hover:bg-slate-100 cursor-pointer"
                    >
                      Copy CERT-In Draft
                    </button>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    <details className="bg-white border border-slate-200 rounded p-2">
                      <summary className="font-semibold cursor-pointer">Hindi Incident Report</summary>
                      <pre className="mt-2 whitespace-pre-wrap text-[11px] text-slate-800">{inc.hindi_report}</pre>
                    </details>
                    <details className="bg-white border border-slate-200 rounded p-2">
                      <summary className="font-semibold cursor-pointer">CERT-In Report Draft (Never Auto-Sent)</summary>
                      <pre className="mt-2 whitespace-pre-wrap text-[11px] text-slate-800">{inc.cert_in_draft}</pre>
                    </details>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </section>

      {/* Bottom 4-Panel Ops Strip */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
          <h3 className="text-xs font-bold text-[#0B3D91] uppercase tracking-wide border-b border-slate-200 pb-2 mb-2">
            Clickable Attack History ({recentFlows.length})
          </h3>
          <p className="text-[10px] text-slate-500 mb-2">Click any row to replay it in the live diagram above.</p>
          <div className="max-h-60 overflow-y-auto space-y-1.5 text-xs">
            {recentFlows.map((fl) => (
              <button
                key={fl.event_id}
                type="button"
                onClick={() => setActiveFlow(fl)}
                className="w-full text-left border border-slate-200 hover:border-sky-400 hover:bg-sky-50 rounded-lg p-2 cursor-pointer transition-colors"
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="font-bold text-slate-900 truncate">
                    {fl.plain_guide?.label_en || fl.attack_type}
                  </span>
                  <span
                    className={`text-[9px] font-bold px-1.5 py-0.5 rounded shrink-0 ${
                      fl.origin === 'external'
                        ? 'bg-red-100 text-red-800'
                        : 'bg-amber-100 text-amber-800'
                    }`}
                  >
                    {fl.origin === 'external' ? 'EXTERNAL' : 'SIMULATOR'}
                  </span>
                </div>
                <div className="text-[10px] text-slate-500 mt-0.5 font-mono">
                  {formatShortClock(fl.created_at)} · {fl.source_ip}
                  {fl.http_status ? ` · HTTP ${fl.http_status}` : ''}
                </div>
              </button>
            ))}
          </div>
        </section>

        <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
          <h3 className="text-xs font-bold text-[#0B3D91] uppercase tracking-wide border-b border-slate-200 pb-2 mb-2">
            Blocked IPs ({blockedIps.length})
          </h3>
          <div className="max-h-64 overflow-y-auto space-y-1.5 text-xs">
            {blockedIps.length === 0 ? (
              <p className="text-slate-500 text-[11px]">No IPs currently blocked.</p>
            ) : (
              blockedIps.map((b) => (
                <div key={b.ip} className="flex items-center justify-between border border-slate-200 rounded-lg p-2 bg-slate-50">
                  <div className="min-w-0">
                    <div className="font-mono font-bold text-slate-900">{b.ip}</div>
                    <div className="text-[10px] text-slate-500 truncate">{b.reason}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => adminPost('/admin/unblock-ip', { ip: b.ip })}
                    className="ml-2 px-2 py-1 text-[10px] font-semibold bg-white border border-slate-300 rounded hover:bg-slate-100 cursor-pointer shrink-0"
                  >
                    Unblock
                  </button>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
          <h3 className="text-xs font-bold text-[#0B3D91] uppercase tracking-wide border-b border-slate-200 pb-2 mb-2">
            Telegram Alert Outbox ({telegramOutbox.length})
          </h3>
          <div className="max-h-64 overflow-y-auto space-y-1.5 text-xs">
            {telegramOutbox.length === 0 ? (
              <p className="text-slate-500 text-[11px]">Alerts queued during incidents appear here.</p>
            ) : (
              telegramOutbox.map((m, idx) => (
                <div key={idx} className="border border-slate-200 rounded-lg p-2 bg-slate-50">
                  <div className="flex items-center justify-between text-[10px] text-slate-500">
                    <span className="font-mono">{formatShortClock(m.timestamp)}</span>
                    <span className={m.delivered_live ? 'text-emerald-700 font-bold' : 'text-sky-700 font-semibold'}>
                      {m.delivered_live ? 'SENT LIVE' : 'LOCAL OUTBOX'}
                    </span>
                  </div>
                  <pre className="mt-1 whitespace-pre-wrap text-[10px] text-slate-800 font-sans">
                    {m.message}
                  </pre>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
          <h3 className="text-xs font-bold text-[#0B3D91] uppercase tracking-wide border-b border-slate-200 pb-2 mb-2">
            Append-Only Backups ({(overview?.backups || []).length})
          </h3>
          <div className="max-h-64 overflow-y-auto space-y-1.5 text-xs">
            {(overview?.backups || []).map((b) => (
              <div key={b.id} className="border border-slate-200 rounded-lg p-2 bg-slate-50">
                <div className="font-semibold text-slate-900">
                  #{b.id} ({b.backup_type}) — {b.row_count} rows
                </div>
                <div className="text-[10px] text-slate-500">{formatIST(b.created_at)}</div>
                <div className="font-mono text-[10px] text-slate-600 truncate mt-0.5">
                  SHA-256: {b.sha256}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  )
}
