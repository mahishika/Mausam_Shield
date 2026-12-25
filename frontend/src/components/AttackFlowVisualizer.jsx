import React, { useEffect, useMemo, useState } from 'react'
import { formatShortClock } from '../utils/time'

const NODES = {
  attacker: { x: 64, y: 145, w: 120, h: 66, label: 'External', sub: 'User / Attacker' },
  gateway: { x: 245, y: 145, w: 138, h: 66, label: 'WAF Shield', sub: 'Gateway :8080' },
  admin: { x: 245, y: 42, w: 138, h: 52, label: 'Admin API', sub: 'Local Only :5004' },
  main: { x: 455, y: 92, w: 132, h: 58, label: 'api-main', sub: 'Primary :5002' },
  standby: { x: 455, y: 196, w: 132, h: 58, label: 'api-standby', sub: 'Backup :5003' },
  monitor: { x: 650, y: 42, w: 134, h: 54, label: 'Monitor', sub: 'Auto-Guard :5005' },
  backup: { x: 650, y: 248, w: 134, h: 52, label: 'Backup Vault', sub: 'Append-Only :5006' },
  citizen: { x: 650, y: 145, w: 134, h: 66, label: 'Citizen Portal', sub: 'Weather + Bot' },
}

const NODE_ICONS = {
  attacker: (
    <path d="M12 3l8 4v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7l8-4zm0 5v5m0 3h.01" />
  ),
  gateway: (
    <path d="M12 2L4 5v6c0 5 3.4 9.5 8 11 4.6-1.5 8-6 8-11V5l-8-3zm-2 10l2 2 4-4" />
  ),
  admin: (
    <path d="M12 11a4 4 0 100-8 4 4 0 000 8zm-7 9a7 7 0 0114 0" />
  ),
  main: (
    <path d="M4 6h16v4H4zM4 14h16v4H4zM8 8h.01M8 16h.01" />
  ),
  standby: (
    <path d="M4 6h16v4H4zM4 14h16v4H4zM16 8h.01M16 16h.01" />
  ),
  monitor: (
    <path d="M3 12h4l3-7 4 14 3-7h4" />
  ),
  backup: (
    <path d="M5 7c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3zm0 0v5c0 1.7 3.1 3 7 3s7-1.3 7-3V7m-14 5v5c0 1.7 3.1 3 7 3s7-1.3 7-3v-5" />
  ),
  citizen: (
    <path d="M12 3v2m0 14v2M4.9 4.9l1.4 1.4m11.4 11.4l1.4 1.4M3 12h2m14 0h2M8 15a4 4 0 118 0H8z" />
  ),
}

export default function AttackFlowVisualizer({
  activeFlow,
  activeApi = 'api-main',
  shieldOn = true,
  servicesHealth = {},
  onSwitchToUser,
  onClearFlow,
}) {
  const [flowLang, setFlowLang] = useState('en')
  const [visibleStepIdx, setVisibleStepIdx] = useState(0)
  const [replayNonce, setReplayNonce] = useState(0)

  const steps = activeFlow?.flow_steps || []
  const flowKey = activeFlow
    ? `${activeFlow.event_id || activeFlow.attack_type}-${activeFlow.created_at || ''}-${replayNonce}`
    : 'idle'

  useEffect(() => {
    if (!steps.length) {
      setVisibleStepIdx(0)
      return
    }
    setVisibleStepIdx(0)
    const timers = steps.slice(1).map((_, idx) =>
      setTimeout(() => {
        setVisibleStepIdx(idx + 1)
      }, (idx + 1) * 650)
    )
    return () => timers.forEach(clearTimeout)
  }, [flowKey, steps.length])

  const currentStep = steps[visibleStepIdx] || steps[steps.length - 1] || null
  const visitedNodes = useMemo(() => {
    if (!steps.length) return new Set()
    return new Set(steps.slice(0, visibleStepIdx + 1).map((s) => s.node))
  }, [steps, visibleStepIdx])

  const guide = activeFlow?.plain_guide || null
  const isStandby = activeApi === 'api-standby'
  const mainDown = servicesHealth['api-main'] && !servicesHealth['api-main'].ok
  const isExternal = activeFlow?.origin === 'external'
  const shieldBlocked = activeFlow && activeFlow.shield_active !== false

  function nodeStyle(id) {
    const isCurrent = currentStep?.node === id
    const isVisited = visitedNodes.has(id)

    if (id === 'citizen') {
      return {
        fill: '#064e3b',
        stroke: isCurrent ? '#34d399' : '#10b981',
        badge: isStandby ? 'LIVE (BACKUP)' : 'LIVE · SAFE',
        badgeColor: '#10b981',
        pulse: isCurrent,
      }
    }
    if (id === 'main' && (isStandby || mainDown)) {
      return {
        fill: '#450a0a',
        stroke: '#ef4444',
        badge: 'ISOLATED 503',
        badgeColor: '#ef4444',
        pulse: true,
      }
    }
    if (id === 'standby' && isStandby) {
      return {
        fill: '#064e3b',
        stroke: '#34d399',
        badge: 'ACTIVE NOW',
        badgeColor: '#10b981',
        pulse: true,
      }
    }
    if (id === 'gateway' && !shieldOn) {
      return {
        fill: '#451a03',
        stroke: '#f59e0b',
        badge: 'SHIELD OFF',
        badgeColor: '#f59e0b',
        pulse: true,
      }
    }
    if (isCurrent) {
      if (id === 'attacker') {
        return {
          fill: '#450a0a',
          stroke: '#f87171',
          badge: isExternal ? 'EXTERNAL HIT' : 'SIMULATED HIT',
          badgeColor: '#ef4444',
          pulse: true,
        }
      }
      if (id === 'backup') {
        return {
          fill: '#082f49',
          stroke: '#38bdf8',
          badge: 'RESTORING',
          badgeColor: '#38bdf8',
          pulse: true,
        }
      }
      return {
        fill: '#172554',
        stroke: '#60a5fa',
        badge:
          id === 'gateway' && activeFlow?.http_status
            ? `BLOCKED ${activeFlow.http_status}`
            : currentStep?.phase?.toUpperCase() || 'ACTIVE',
        badgeColor: id === 'gateway' && shieldBlocked ? '#10b981' : '#38bdf8',
        pulse: true,
      }
    }
    if (isVisited) {
      return {
        fill: id === 'attacker' ? '#3f1515' : '#0f2942',
        stroke: id === 'attacker' ? '#f87171' : '#38bdf8',
        badge:
          id === 'gateway' && activeFlow?.http_status
            ? `${shieldBlocked ? 'BLOCKED' : 'PASSED'} ${activeFlow.http_status}`
            : id === 'backup'
            ? 'VERIFIED'
            : '',
        badgeColor: id === 'attacker' ? '#ef4444' : '#38bdf8',
        pulse: false,
      }
    }
    return {
      fill: '#0f172a',
      stroke: '#334155',
      badge: id === 'gateway' ? 'SHIELD ON' : id === 'main' ? 'PRIMARY' : '',
      badgeColor: id === 'gateway' ? '#10b981' : '#64748b',
      pulse: false,
    }
  }

  function pipeColor(from, to) {
    if (activeFlow) {
      if (from === 'attacker' && to === 'gateway' && visitedNodes.has('attacker')) {
        return shieldBlocked ? '#ef4444' : '#f59e0b'
      }
      if (from === 'gateway' && to === 'standby' && isStandby) return '#10b981'
      if (from === 'standby' && to === 'citizen' && isStandby) return '#10b981'
      if (from === 'monitor' && to === 'backup' && visitedNodes.has('backup')) return '#38bdf8'
      if (from === 'backup' && to === 'citizen' && visitedNodes.has('backup')) return '#38bdf8'
      if (from === 'attacker' && to === 'admin' && visitedNodes.has('admin')) return '#ef4444'
      if (from === 'admin' && to === 'monitor' && visitedNodes.has('monitor')) return '#38bdf8'
    }
    if (isStandby && (from === 'gateway' && to === 'standby')) return '#10b981'
    if (isStandby && (from === 'standby' && to === 'citizen')) return '#10b981'
    if (!isStandby && ((from === 'gateway' && to === 'main') || (from === 'main' && to === 'citizen'))) {
      return '#22c55e'
    }
    return '#334155'
  }

  function isPipeActive(from, to) {
    if (isStandby && ((from === 'gateway' && to === 'standby') || (from === 'standby' && to === 'citizen'))) return true
    if (!isStandby && ((from === 'gateway' && to === 'main') || (from === 'main' && to === 'citizen'))) return true
    if (!activeFlow) return false
    return visitedNodes.has(from) && visitedNodes.has(to)
  }

  return (
    <section className="rounded-xl overflow-hidden border border-slate-800 bg-slate-950 text-slate-100 shadow-lg">
      {/* Top header strip */}
      <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 bg-slate-900/80">
        <div className="flex flex-wrap items-center gap-2.5">
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-bold tracking-wide uppercase ${
              activeFlow
                ? isExternal
                  ? 'bg-red-500/20 text-red-300 border border-red-500/50'
                  : 'bg-amber-500/20 text-amber-300 border border-amber-500/50'
                : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
            }`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                activeFlow ? (isExternal ? 'bg-red-400 animate-ping' : 'bg-amber-400') : 'bg-emerald-400'
              }`}
            />
            {activeFlow
              ? isExternal
                ? 'Live External Attack Caught'
                : 'Simulator Flow Active'
              : 'All Systems Guarded — Watching Live'}
          </span>
          {activeFlow && (
            <span className="text-xs text-slate-300 font-semibold">
              {flowLang === 'hi' ? guide?.label_hi : guide?.label_en}
              {activeFlow.source_ip ? (
                <span className="font-mono text-slate-400 font-normal ml-2">
                  from {activeFlow.source_ip}
                </span>
              ) : null}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <div className="inline-flex rounded-lg border border-slate-700 overflow-hidden bg-slate-900">
            <button
              type="button"
              onClick={() => setFlowLang('en')}
              className={`px-2.5 py-1 font-semibold cursor-pointer ${
                flowLang === 'en' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              English
            </button>
            <button
              type="button"
              onClick={() => setFlowLang('hi')}
              className={`px-2.5 py-1 font-semibold cursor-pointer ${
                flowLang === 'hi' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              हिन्दी
            </button>
          </div>
          {activeFlow && (
            <>
              <button
                type="button"
                onClick={() => setReplayNonce((n) => n + 1)}
                className="px-2.5 py-1 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-100 font-semibold cursor-pointer"
              >
                ↻ Replay
              </button>
              {onClearFlow && (
                <button
                  type="button"
                  onClick={onClearFlow}
                  className="px-2 py-1 rounded-lg border border-slate-700 text-slate-400 hover:text-white cursor-pointer"
                >
                  Clear
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {/* Interactive SVG Architecture Flow */}
      <div className="px-2 pt-3 pb-1 overflow-x-auto">
        <svg
          viewBox="0 0 850 300"
          className="w-full min-w-[660px] h-auto select-none"
          role="img"
          aria-label="MausamShield Live Attack-to-Defense Flow Diagram"
        >
          <defs>
            <pattern id="ms-grid" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#1e293b" strokeWidth="0.6" />
            </pattern>
            <marker id="arr-slate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#475569" />
            </marker>
            <marker id="arr-green" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#10b981" />
            </marker>
            <marker id="arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#ef4444" />
            </marker>
            <marker id="arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#38bdf8" />
            </marker>
          </defs>

          <rect x="0" y="0" width="850" height="300" fill="url(#ms-grid)" opacity="0.6" />

          {/* Connecting Pipes */}
          {[
            { id: 'atk-gw', from: 'attacker', to: 'gateway', d: 'M 184 178 L 245 178' },
            { id: 'atk-adm', from: 'attacker', to: 'admin', d: 'M 124 145 Q 160 68 245 68' },
            { id: 'adm-mon', from: 'admin', to: 'monitor', d: 'M 383 68 L 650 68' },
            { id: 'gw-main', from: 'gateway', to: 'main', d: 'M 383 162 C 415 162, 420 121, 455 121' },
            { id: 'gw-stby', from: 'gateway', to: 'standby', d: 'M 383 190 C 415 190, 420 225, 455 225' },
            { id: 'main-cit', from: 'main', to: 'citizen', d: 'M 587 121 C 618 121, 618 162, 650 162' },
            { id: 'stby-cit', from: 'standby', to: 'citizen', d: 'M 587 225 C 618 225, 618 190, 650 190' },
            { id: 'mon-main', from: 'monitor', to: 'main', d: 'M 650 82 Q 610 82 587 104' },
            { id: 'mon-bkp', from: 'monitor', to: 'backup', d: 'M 792 69 C 830 69, 830 274, 784 274' },
            { id: 'bkp-cit', from: 'backup', to: 'citizen', d: 'M 717 248 L 717 211' },
          ].map((edge) => {
            const color = pipeColor(edge.from, edge.to)
            const active = isPipeActive(edge.from, edge.to)
            const marker =
              color === '#ef4444'
                ? 'url(#arr-red)'
                : color === '#10b981' || color === '#22c55e'
                ? 'url(#arr-green)'
                : color === '#38bdf8'
                ? 'url(#arr-blue)'
                : 'url(#arr-slate)'
            return (
              <path
                key={edge.id}
                d={edge.d}
                fill="none"
                stroke={color}
                strokeWidth={active ? 3 : 1.75}
                strokeOpacity={active ? 0.95 : 0.45}
                markerEnd={marker}
                className={
                  active
                    ? color === '#ef4444'
                      ? 'ms-flow-line-fast'
                      : 'ms-flow-line'
                    : ''
                }
              />
            )
          })}

          {/* Zone Labels */}
          <text x="124" y="250" textAnchor="middle" fill="#64748b" fontSize="10" fontWeight="700" letterSpacing="1">
            PUBLIC INTERNET
          </text>
          <text x="520" y="286" textAnchor="middle" fill="#64748b" fontSize="10" fontWeight="700" letterSpacing="1">
            ISOLATED PRIVATE DEFENSE &amp; FAILOVER MESH
          </text>

          {/* Nodes */}
          {Object.entries(NODES).map(([id, n]) => {
            const st = nodeStyle(id)
            const cx = n.x + n.w / 2
            const cy = n.y + n.h / 2
            return (
              <g key={id}>
                {st.pulse && (
                  <rect
                    x={n.x - 4}
                    y={n.y - 4}
                    width={n.w + 8}
                    height={n.h + 8}
                    rx="14"
                    fill="none"
                    stroke={st.stroke}
                    strokeWidth="2.5"
                    className="ms-pulse-ring"
                    style={{ transformOrigin: `${cx}px ${cy}px` }}
                  />
                )}
                <rect
                  x={n.x}
                  y={n.y}
                  width={n.w}
                  height={n.h}
                  rx="10"
                  fill={st.fill}
                  stroke={st.stroke}
                  strokeWidth="2"
                />
                <g
                  transform={`translate(${n.x + 12}, ${n.y + (n.h - 20) / 2})`}
                  fill="none"
                  stroke={st.stroke}
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  {NODE_ICONS[id]}
                </g>
                <text
                  x={n.x + 40}
                  y={n.y + n.h / 2 - 3}
                  fill="#f8fafc"
                  fontSize="12"
                  fontWeight="700"
                >
                  {n.label}
                </text>
                <text
                  x={n.x + 40}
                  y={n.y + n.h / 2 + 12}
                  fill="#94a3b8"
                  fontSize="10"
                >
                  {n.sub}
                </text>
                {st.badge && (
                  <g>
                    <rect
                      x={n.x + n.w / 2 - 48}
                      y={n.y - 11}
                      width="96"
                      height="18"
                      rx="9"
                      fill={st.badgeColor}
                    />
                    <text
                      x={n.x + n.w / 2}
                      y={n.y + 1.5}
                      textAnchor="middle"
                      fill="#020617"
                      fontSize="9"
                      fontWeight="800"
                    >
                      {st.badge}
                    </text>
                  </g>
                )}
              </g>
            )
          })}
        </svg>
      </div>

      {/* Plain-language Layman Explainer + Step-by-Step Storyboard */}
      <div className="px-4 pb-4 pt-2 border-t border-slate-800/80 space-y-3">
        {!activeFlow ? (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
              <div className="text-emerald-400 font-bold uppercase tracking-wide text-[10px]">
                {flowLang === 'hi' ? '1. बाहरी हमला' : '1. External Attack'}
              </div>
              <p className="text-slate-300 mt-1 leading-relaxed">
                {flowLang === 'hi'
                  ? 'नीचे से कोई भी सिम्युलेटर बटन दबाएँ या टर्मिनल से असली curl हमला भेजें — यह स्क्रीन अपने-आप लाइव दिखेगी।'
                  : 'Click any attack button below or run a real curl attack from outside — this live flow lights up automatically within 2.5 seconds.'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
              <div className="text-sky-400 font-bold uppercase tracking-wide text-[10px]">
                {flowLang === 'hi' ? '2. कब · क्या · कैसे' : '2. When · What · How'}
              </div>
              <p className="text-slate-300 mt-1 leading-relaxed">
                {flowLang === 'hi'
                  ? 'हर कदम सरल भाषा में समय (ms) के साथ दिखाया जाएगा — बिना किसी मुश्किल तकनीकी शब्द के।'
                  : 'Every single defense step plays out in plain language with exact timestamps and millisecond response times.'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 flex flex-col justify-between">
              <div>
                <div className="text-amber-400 font-bold uppercase tracking-wide text-[10px]">
                  {flowLang === 'hi' ? '3. आम नागरिक सुरक्षित' : '3. Zero Citizen Downtime'}
                </div>
                <p className="text-slate-300 mt-1 leading-relaxed">
                  {flowLang === 'hi'
                    ? 'जब अंदर लड़ाई चले, तब भी यूज़र को ताज़ा मौसम और बॉट के सही जवाब लगातार मिलते रहते हैं।'
                    : 'Even during server compromise or tampering, citizens keep getting verified weather and Bot answers.'}
                </p>
              </div>
              {onSwitchToUser && (
                <button
                  type="button"
                  onClick={onSwitchToUser}
                  className="mt-2 self-start px-3 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold cursor-pointer"
                >
                  {flowLang === 'hi' ? '→ यूज़र व्यू जाँचें' : '→ Check Citizen View'}
                </button>
              )}
            </div>
          </div>
        ) : (
          <>
            {/* 3 Layman Cards */}
            {guide && (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs">
                <div className="rounded-lg border border-red-500/30 bg-red-950/30 p-3">
                  <div className="text-red-300 font-bold uppercase text-[10px] tracking-wide">
                    {flowLang === 'hi' ? 'क्या हुआ (What Happened)' : 'What Happened'}
                  </div>
                  <p className="text-slate-100 mt-1 leading-relaxed">
                    {flowLang === 'hi' ? guide.layman_what_hi : guide.layman_what_en}
                  </p>
                  {activeFlow.payload_preview && (
                    <div className="mt-2 font-mono text-[10px] bg-black/40 border border-red-500/20 rounded px-2 py-1 text-red-200 break-all">
                      {activeFlow.payload_preview}
                    </div>
                  )}
                </div>
                <div className="rounded-lg border border-sky-500/30 bg-sky-950/30 p-3">
                  <div className="text-sky-300 font-bold uppercase text-[10px] tracking-wide">
                    {flowLang === 'hi' ? 'कैसे रोका (How We Stopped It)' : 'How MausamShield Stopped It'}
                  </div>
                  <p className="text-slate-100 mt-1 leading-relaxed">
                    {flowLang === 'hi' ? guide.layman_how_hi : guide.layman_how_en}
                  </p>
                </div>
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/30 p-3 flex flex-col justify-between">
                  <div>
                    <div className="text-emerald-300 font-bold uppercase text-[10px] tracking-wide">
                      {flowLang === 'hi' ? 'यूज़र पर असर (Citizen Impact)' : 'Impact on Citizens'}
                    </div>
                    <p className="text-slate-100 mt-1 leading-relaxed">
                      {flowLang === 'hi' ? guide.layman_impact_hi : guide.layman_impact_en}
                    </p>
                  </div>
                  {onSwitchToUser && (
                    <button
                      type="button"
                      onClick={onSwitchToUser}
                      className="mt-2 self-start px-3 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold cursor-pointer"
                    >
                      {flowLang === 'hi' ? '→ अभी यूज़र व्यू देखें' : '→ Verify on Citizen View'}
                    </button>
                  )}
                </div>
              </div>
            )}

            {/* Step-by-Step Storyboard Timeline */}
            {steps.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span className="font-bold uppercase tracking-wide">
                    {flowLang === 'hi' ? 'लाइव डिफ़ेंस टाइमलाइन (कब · क्या · कैसे)' : 'Live Defense Timeline (When · What · How)'}
                  </span>
                  <span className="font-mono">
                    Step {Math.min(visibleStepIdx + 1, steps.length)} / {steps.length}
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
                  {steps.slice(0, visibleStepIdx + 1).map((st, idx) => {
                    const isLatest = idx === visibleStepIdx
                    const cls =
                      st.status === 'alert'
                        ? 'border-red-500/50 bg-red-950/40'
                        : st.status === 'warn'
                        ? 'border-amber-500/50 bg-amber-950/40'
                        : st.status === 'safe'
                        ? 'border-emerald-500/40 bg-emerald-950/30'
                        : 'border-sky-500/40 bg-sky-950/30'
                    return (
                      <div
                        key={st.step}
                        className={`ms-fade-up rounded-lg border p-2.5 text-xs ${cls} ${
                          isLatest ? 'ring-1 ring-white/40' : ''
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1 text-[10px] font-mono text-slate-300">
                          <span className="font-bold">#{st.step} · +{st.elapsed_ms} ms</span>
                          <span>{formatShortClock(st.ts)}</span>
                        </div>
                        <div className="font-bold text-white mt-1">
                          {flowLang === 'hi' ? st.title_hi : st.title_en}
                        </div>
                        <div className="text-slate-300 text-[11px] mt-0.5 leading-snug">
                          {flowLang === 'hi' ? st.detail_hi : st.detail_en}
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  )
}
