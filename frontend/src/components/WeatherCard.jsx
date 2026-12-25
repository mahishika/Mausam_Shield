import React from 'react'
import { formatIST, formatRelativeTime } from '../utils/time'

function aqiBadge(aqi) {
  if (aqi <= 50) return { label: 'Good', cls: 'bg-emerald-100 text-emerald-900 border-emerald-300' }
  if (aqi <= 100) return { label: 'Satisfactory', cls: 'bg-lime-100 text-lime-900 border-lime-300' }
  if (aqi <= 200) return { label: 'Moderate', cls: 'bg-amber-100 text-amber-900 border-amber-300' }
  return { label: 'Poor', cls: 'bg-red-100 text-red-900 border-red-300' }
}

function WeatherIcon({ condition = '' }) {
  const c = condition.toLowerCase()
  if (c.includes('rain') || c.includes('drizzle') || c.includes('shower')) {
    return (
      <svg className="w-9 h-9 text-sky-600 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
        <path d="M6 15a4 4 0 01-.5-8 6 6 0 0111.5-1A4.5 4.5 0 0118 15H6z" />
        <path d="M8 18l-1 3M12 18l-1 3M16 18l-1 3" strokeLinecap="round" />
      </svg>
    )
  }
  if (c.includes('cloud') || c.includes('overcast')) {
    return (
      <svg className="w-9 h-9 text-slate-500 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
        <path d="M6 18a4 4 0 01-.5-8 6 6 0 0111.5-1A4.5 4.5 0 0118 18H6z" />
      </svg>
    )
  }
  if (c.includes('fog') || c.includes('mist') || c.includes('haze')) {
    return (
      <svg className="w-9 h-9 text-slate-500 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
        <path d="M4 9h16M3 13h18M5 17h14" strokeLinecap="round" />
      </svg>
    )
  }
  return (
    <svg className="w-9 h-9 text-amber-500 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4l1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4l1.4-1.4" strokeLinecap="round" />
    </svg>
  )
}

function ForecastChart({ forecast }) {
  if (!forecast || forecast.length < 2) return null
  const mins = forecast.map((f) => Number(f.min_c))
  const maxs = forecast.map((f) => Number(f.max_c))
  const lo = Math.min(...mins) - 2
  const hi = Math.max(...maxs) + 2
  const span = Math.max(1, hi - lo)
  const w = 420
  const h = 110
  const padX = 28
  const padY = 16

  const toX = (i) => padX + (i * (w - padX * 2)) / (forecast.length - 1)
  const toY = (v) => h - padY - ((v - lo) / span) * (h - padY * 2)

  const maxPts = forecast.map((f, i) => `${toX(i)},${toY(Number(f.max_c))}`).join(' ')
  const minPts = forecast.map((f, i) => `${toX(i)},${toY(Number(f.min_c))}`).join(' ')

  return (
    <div className="mt-3 border border-slate-200 rounded-lg bg-white p-2.5">
      <div className="flex items-center justify-between text-[11px] text-slate-600 mb-1">
        <span className="font-semibold uppercase tracking-wide">5-Day Temperature Trend (°C)</span>
        <div className="flex gap-3">
          <span className="text-[#B45309] font-semibold">— Max</span>
          <span className="text-[#0B3D91] font-semibold">— Min</span>
        </div>
      </div>
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-28" role="img" aria-label="5-Day Temperature Trend">
        <line x1={padX} y1={padY} x2={w - padX} y2={padY} stroke="#E2E8F0" strokeDasharray="3 3" />
        <line x1={padX} y1={h / 2} x2={w - padX} y2={h / 2} stroke="#E2E8F0" strokeDasharray="3 3" />
        <line x1={padX} y1={h - padY} x2={w - padX} y2={h - padY} stroke="#E2E8F0" strokeDasharray="3 3" />
        <polyline fill="none" stroke="#D97706" strokeWidth="2.5" points={maxPts} />
        <polyline fill="none" stroke="#0B3D91" strokeWidth="2.5" points={minPts} />
        {forecast.map((f, i) => (
          <g key={i}>
            <circle cx={toX(i)} cy={toY(Number(f.max_c))} r="3.5" fill="#D97706" />
            <text x={toX(i)} y={toY(Number(f.max_c)) - 6} textAnchor="middle" fontSize="9" fill="#92400E" fontWeight="600">
              {f.max_c}°
            </text>
            <circle cx={toX(i)} cy={toY(Number(f.min_c))} r="3.5" fill="#0B3D91" />
            <text x={toX(i)} y={toY(Number(f.min_c)) + 12} textAnchor="middle" fontSize="9" fill="#1E3A8A" fontWeight="600">
              {f.min_c}°
            </text>
          </g>
        ))}
      </svg>
    </div>
  )
}

export default function WeatherCard({
  t,
  lang,
  cities,
  selectedCity,
  setSelectedCity,
  lastSyncAt,
  servedBy = 'api-main',
  lowData,
}) {
  const current = cities.find((c) => c.city === selectedCity) || cities[0] || null

  if (!current) {
    return (
      <div className="bg-white border border-slate-300 rounded-xl p-6 text-sm text-slate-600">
        Loading verified weather data...
      </div>
    )
  }

  const aqiInfo = aqiBadge(current.aqi ?? 75)
  const updatedIso = current.updated_at || lastSyncAt
  const isStandby = servedBy === 'api-standby'

  return (
    <section className="space-y-4">
      {/* National Multi-City Strip */}
      <div className="bg-white border border-slate-300 rounded-xl p-3.5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
          <div className="text-[11px] font-bold uppercase tracking-wide text-slate-600">
            {lang === 'hi' ? 'राष्ट्रीय मौसम अवलोकन (12 प्रमुख शहर)' : 'National Weather Overview (12 Major Cities)'}
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            {isStandby && (
              <span className="px-2 py-0.5 rounded-full bg-emerald-100 border border-emerald-300 text-emerald-900 font-bold">
                {lang === 'hi' ? 'बैकअप सर्वर से लाइव' : 'Running on Backup Server (Zero Downtime)'}
              </span>
            )}
            <span className="px-2 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-700 font-medium">
              {t.lastUpdated}: <strong>{formatRelativeTime(updatedIso, lang)}</strong>
            </span>
          </div>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-2">
          {cities.map((c) => {
            const active = c.city === current.city
            return (
              <button
                key={c.city}
                type="button"
                onClick={() => setSelectedCity(c.city)}
                className={`text-left border rounded-lg p-2.5 transition-all cursor-pointer ${
                  active
                    ? 'border-[#0B3D91] bg-blue-50 ring-1 ring-[#0B3D91] shadow-xs'
                    : 'border-slate-200 bg-slate-50 hover:bg-slate-100'
                }`}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="text-xs font-bold text-slate-900 truncate">{c.city}</span>
                  <span className="text-xs font-bold text-[#0B3D91] tabular-nums">{c.temp_c}°C</span>
                </div>
                <div className="text-[11px] text-slate-600 truncate mt-0.5">
                  {lang === 'hi' ? c.condition_hi : c.condition_en}
                </div>
              </button>
            )
          })}
        </div>
      </div>

      {/* Selected City Detail Card */}
      <div className="bg-white border border-slate-300 rounded-xl p-5 shadow-xs">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-slate-200 pb-3.5">
          <div>
            <label
              htmlFor="city-select"
              className="block text-[11px] font-bold uppercase tracking-wide text-slate-500"
            >
              {t.selectCity}
            </label>
            <select
              id="city-select"
              value={current.city}
              onChange={(e) => setSelectedCity(e.target.value)}
              className="mt-1 border border-slate-300 rounded-lg px-3 py-1.5 text-sm font-bold bg-white text-slate-900"
            >
              {cities.map((c) => (
                <option key={c.city} value={c.city}>
                  {c.city}, {c.state}
                </option>
              ))}
            </select>
          </div>

          <div className="text-xs bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 space-y-0.5">
            <div className="flex items-center gap-1.5 text-slate-800">
              <span className="w-2 h-2 rounded-full bg-emerald-500" />
              <span className="font-semibold">{t.lastUpdated}:</span>
              <strong className="text-[#0B3D91]">{formatRelativeTime(updatedIso, lang)}</strong>
              <span className="text-slate-500 font-mono text-[11px]">({formatIST(updatedIso)})</span>
            </div>
            <div className="text-slate-600">
              <span className="font-semibold">{t.source}:</span> {current.source} ·{' '}
              <span className="font-mono text-[11px]">{servedBy}</span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-4">
          <div className="bg-gradient-to-br from-slate-50 to-blue-50/60 border border-slate-200 rounded-xl p-4 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <WeatherIcon condition={current.condition_en} />
                  <div className="text-4xl font-extrabold text-[#0B3D91] tabular-nums">
                    {current.temp_c}°C
                  </div>
                </div>
                <span className={`text-[11px] font-bold px-2 py-0.5 rounded-full border ${aqiInfo.cls}`}>
                  AQI {current.aqi ?? 75} ({aqiInfo.label})
                </span>
              </div>
              <div className="text-sm font-semibold text-slate-800 mt-2">
                {lang === 'hi' ? current.condition_hi : current.condition_en}
              </div>
              {current.age_hours > 6 && (
                <div className="mt-2 text-[11px] font-semibold text-amber-900 bg-amber-50 border border-amber-300 rounded px-2 py-1">
                  {lang === 'hi'
                    ? 'ध्यान दें: कैश डेटा 6 घंटे से पुराना है।'
                    : 'Note: Cached data is more than 6 hours old.'}
                </div>
              )}
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs text-slate-700 mt-4 pt-3 border-t border-slate-200">
              <div>
                <span className="text-slate-500">{t.feelsLike}:</span>{' '}
                <strong className="tabular-nums">{current.feels_like_c}°C</strong>
              </div>
              <div>
                <span className="text-slate-500">{t.humidity}:</span>{' '}
                <strong className="tabular-nums">{current.humidity}%</strong>
              </div>
              <div>
                <span className="text-slate-500">{t.wind}:</span>{' '}
                <strong className="tabular-nums">{current.wind_kph} km/h</strong>
              </div>
              <div>
                <span className="text-slate-500">UV / Precip:</span>{' '}
                <strong className="tabular-nums">{current.uv_index ?? 5.0} / {current.precip_mm ?? 0} mm</strong>
              </div>
            </div>
          </div>

          {!lowData && current.forecast && (
            <div className="md:col-span-2">
              <h3 className="text-xs font-bold uppercase tracking-wide text-slate-600 mb-2">
                {t.forecast5Day}
              </h3>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                {current.forecast.map((f, idx) => (
                  <div
                    key={idx}
                    className="border border-slate-200 rounded-lg p-2.5 bg-slate-50 text-xs"
                  >
                    <div className="font-bold text-slate-800">{f.day}</div>
                    <div className="text-slate-600 mt-1 min-h-8">
                      {lang === 'hi' ? f.condition_hi : f.condition_en}
                    </div>
                    <div className="mt-2 font-bold tabular-nums text-[#0B3D91]">
                      {f.min_c}° / {f.max_c}°C
                    </div>
                  </div>
                ))}
              </div>
              <ForecastChart forecast={current.forecast} />
            </div>
          )}
        </div>

        <div className="mt-4 pt-3 border-t border-slate-200">
          <h3 className="text-xs font-bold uppercase tracking-wide text-slate-600 mb-2">
            {t.radarTitle}
          </h3>
          {lowData ? (
            <div className="text-xs text-slate-600 bg-slate-100 border border-slate-200 rounded-lg p-3">
              {t.radarHiddenLowData}
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <img
                src="/api/radar/radar_india.svg"
                alt="Simulated Doppler Radar"
                className="w-full h-44 object-contain bg-slate-900 rounded-lg border border-slate-300"
              />
              <img
                src="/api/radar/satellite_india.svg"
                alt="Simulated INSAT-3D Satellite"
                className="w-full h-44 object-contain bg-slate-900 rounded-lg border border-slate-300"
              />
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
