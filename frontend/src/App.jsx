import React, { useCallback, useEffect, useState } from 'react'
import { TEXT } from './i18n/translations'
import { fetchWithOfflineFallback } from './utils/api'
import { formatIST, formatRelativeTime } from './utils/time'
import Header from './components/Header'
import PublicNoticeBanner from './components/PublicNoticeBanner'
import WeatherCard from './components/WeatherCard'
import WarningsPanel from './components/WarningsPanel'
import HelpBot from './components/HelpBot'
import SubscribeForm from './components/SubscribeForm'
import StatusPage from './components/StatusPage'
import AdminDashboard from './components/AdminDashboard'

const ADMIN_SESSION_KEY = 'mausam_admin_auth_v1'

export default function App() {
  const [lang, setLang] = useState('en')
  const [lowData, setLowData] = useState(false)
  const [page, setPage] = useState(() =>
    window.location.pathname === '/status' ? 'status' : 'weather'
  )
  const [adminAuth, setAdminAuthState] = useState(() => {
    try {
      const saved = sessionStorage.getItem(ADMIN_SESSION_KEY)
      return saved ? JSON.parse(saved) : null
    } catch {
      return null
    }
  })
  const [cities, setCities] = useState([])
  const [selectedCity, setSelectedCity] = useState('New Delhi')
  const [lastSyncAt, setLastSyncAt] = useState('')
  const [servedBy, setServedBy] = useState('api-main')
  const [warnings, setWarnings] = useState([])
  const [keyFingerprint, setKeyFingerprint] = useState('')
  const [status, setStatus] = useState(null)
  const [isOffline, setIsOffline] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [, setTick] = useState(0)

  const t = TEXT[lang]

  const setAdminAuth = useCallback((nextAuth) => {
    setAdminAuthState(nextAuth)
    try {
      if (nextAuth) sessionStorage.setItem(ADMIN_SESSION_KEY, JSON.stringify(nextAuth))
      else sessionStorage.removeItem(ADMIN_SESSION_KEY)
    } catch {
      // ignore storage errors
    }
  }, [])

  const loadPublicData = useCallback(
    async (showSpinner = false) => {
      if (showSpinner) setRefreshing(true)
      try {
        const [wRes, warnRes, stRes] = await Promise.all([
          fetchWithOfflineFallback(
            `/api/weather?low_data=${lowData ? 'true' : 'false'}`,
            'weather'
          ),
          fetchWithOfflineFallback('/api/warnings', 'warnings'),
          fetchWithOfflineFallback('/api/status', 'status'),
        ])
        setCities(wRes.data.cities || [])
        setLastSyncAt(wRes.data.last_sync_at || stRes.data.last_sync_at || '')
        setServedBy(wRes.data.served_by || stRes.data.active_api || 'api-main')
        setWarnings(warnRes.data.warnings || [])
        setKeyFingerprint(warnRes.data.public_key_fingerprint || '')
        setStatus(stRes.data)
        setIsOffline(wRes.fromCache || warnRes.fromCache || stRes.fromCache)
      } catch {
        setIsOffline(true)
      } finally {
        if (showSpinner) setRefreshing(false)
      }
    },
    [lowData]
  )

  // Fetch immediately on mount, lowData toggle, and whenever switching back to Citizen / Status views
  useEffect(() => {
    loadPublicData(false)
  }, [loadPublicData, page])

  // Keep citizen view live every 8 seconds + keep relative timestamps fresh every 15s
  useEffect(() => {
    const poll = setInterval(() => {
      if (page !== 'admin') loadPublicData(false)
    }, 8000)
    const clock = setInterval(() => setTick((n) => n + 1), 15000)
    return () => {
      clearInterval(poll)
      clearInterval(clock)
    }
  }, [loadPublicData, page])

  const activeApi = status?.active_api || servedBy
  const isStandby = activeApi === 'api-standby'
  const syncTimestamp = status?.last_sync_at || lastSyncAt

  return (
    <div className="min-h-screen flex flex-col bg-slate-100 text-slate-900">
      <Header
        t={t}
        lang={lang}
        setLang={setLang}
        lowData={lowData}
        setLowData={setLowData}
        isOffline={isOffline}
        page={page}
        adminLoggedIn={Boolean(adminAuth)}
        setPage={(p) => {
          setPage(p)
          window.history.replaceState({}, '', p === 'status' ? '/status' : '/')
        }}
      />

      {/* Live Continuity & Freshness Strip */}
      {status && (
        <div
          className={`text-[11px] px-4 py-2 border-b transition-colors ${
            isStandby
              ? 'bg-emerald-950 text-emerald-100 border-emerald-700'
              : 'bg-slate-900 text-slate-200 border-slate-700'
          }`}
        >
          <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span className="inline-flex items-center gap-1.5">
                <span
                  className={`w-2 h-2 rounded-full ${
                    isStandby ? 'bg-amber-400 animate-pulse' : 'bg-emerald-400'
                  }`}
                />
                {lang === 'hi' ? 'सर्वर:' : 'Serving API:'}{' '}
                <strong className="text-white">{activeApi}</strong>
                {isStandby && (
                  <span className="ml-1 px-1.5 py-0.5 rounded bg-emerald-500 text-slate-950 font-bold text-[10px]">
                    {lang === 'hi' ? 'बैकअप चालू · ज़ीरो डाउनटाइम' : 'BACKUP ACTIVE · 0 DOWNTIME'}
                  </span>
                )}
              </span>
              <span>
                {lang === 'hi' ? 'WAF शील्ड:' : 'WAF Shield:'}{' '}
                <strong className={status.shield_enabled ? 'text-emerald-400' : 'text-red-400'}>
                  {status.shield_enabled ? 'ACTIVE' : 'DISABLED'}
                </strong>
              </span>
              <span>
                {lang === 'hi' ? 'चेतावनियाँ:' : 'Warnings:'}{' '}
                <strong className={status.warnings_verified ? 'text-emerald-400' : 'text-amber-400'}>
                  {status.warnings_verified ? 'Ed25519 VERIFIED' : 'UNDER VERIFICATION'}
                </strong>
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 bg-white/10 px-2 py-0.5 rounded font-medium">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                {lang === 'hi' ? 'अंतिम अपडेट:' : 'Last Updated:'}{' '}
                <strong className="text-white">{formatRelativeTime(syncTimestamp, lang)}</strong>
                <span className="hidden sm:inline text-slate-300 font-mono text-[10px]">
                  ({formatIST(syncTimestamp)})
                </span>
              </span>
              <button
                type="button"
                onClick={() => loadPublicData(true)}
                className="px-2 py-0.5 rounded bg-white/15 hover:bg-white/25 text-white font-semibold cursor-pointer"
              >
                {refreshing ? '...' : '↻ Refresh'}
              </button>
            </div>
          </div>
        </div>
      )}

      <PublicNoticeBanner status={status} lang={lang} />

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 py-5 space-y-5">
        {page === 'weather' && (
          <div className="ms-fade-up space-y-5">
            <WeatherCard
              t={t}
              lang={lang}
              cities={cities}
              selectedCity={selectedCity}
              setSelectedCity={setSelectedCity}
              lastSyncAt={syncTimestamp}
              servedBy={activeApi}
              lowData={lowData}
            />
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <WarningsPanel
                t={t}
                lang={lang}
                warnings={warnings}
                publicKeyFingerprint={keyFingerprint}
              />
              <div className="space-y-5">
                <HelpBot
                  t={t}
                  lang={lang}
                  servedBy={activeApi}
                  lastSyncAt={syncTimestamp}
                />
                <SubscribeForm t={t} lang={lang} cities={cities} />
              </div>
            </div>
          </div>
        )}

        {page === 'status' && (
          <div className="ms-fade-up">
            <StatusPage t={t} status={status} />
          </div>
        )}

        {page === 'admin' && (
          <div className="ms-fade-up">
            <AdminDashboard
              auth={adminAuth}
              setAuth={setAdminAuth}
              onRefreshPublic={() => loadPublicData(false)}
              onSwitchToUser={() => {
                setPage('weather')
                window.history.replaceState({}, '', '/')
              }}
            />
          </div>
        )}
      </main>

      <footer className="border-t border-slate-300 bg-white text-xs text-slate-600 py-3 px-4">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <span>
            MausamShield — Resilient Public Weather &amp; Warning Service. {t.tagline}
          </span>
          <span>
            Data Source: Open-Meteo / IMD / NDMA SACHET (Ed25519 Signed) | Emergency:{' '}
            <a
              href="https://sachet.ndma.gov.in/"
              target="_blank"
              rel="noopener noreferrer"
              className="underline text-[#0B3D91]"
            >
              SACHET NDMA
            </a>
          </span>
        </div>
      </footer>
    </div>
  )
}
