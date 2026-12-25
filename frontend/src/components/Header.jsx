import React from 'react'

export default function Header({
  t,
  lang,
  setLang,
  lowData,
  setLowData,
  isOffline,
  page,
  setPage,
  adminLoggedIn,
}) {
  return (
    <header className="bg-gradient-to-r from-[#082E6E] via-[#0B3D91] to-[#1249a8] text-white border-b-4 border-[#D97706] shadow-sm">
      <div className="max-w-7xl mx-auto px-4 py-3 flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div>
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-white/10 border border-white/20 flex items-center justify-center shrink-0">
              <svg
                className="w-6 h-6 text-[#FBBF24]"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                aria-hidden="true"
              >
                <path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z" />
                <path d="M9 12l2 2 4-4" />
              </svg>
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight leading-tight">{t.brand}</h1>
              <p className="text-xs text-blue-100">{t.subbrand}</p>
            </div>
          </div>
          <p className="text-xs text-amber-200 mt-1.5 font-medium">
            {t.tagline}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {isOffline && (
            <span className="px-2.5 py-1 bg-amber-600 text-white font-semibold rounded-lg border border-amber-300">
              {t.offlineMode}
            </span>
          )}
          <button
            type="button"
            onClick={() => setLowData(!lowData)}
            className={`px-2.5 py-1.5 rounded-lg font-medium border cursor-pointer transition-colors ${
              lowData
                ? 'bg-amber-600 border-amber-400 text-white'
                : 'bg-slate-900/60 border-white/20 text-slate-100 hover:bg-slate-900'
            }`}
          >
            {lowData ? t.lowDataOn : t.lowDataOff}
          </button>

          <button
            type="button"
            onClick={() => setLang(lang === 'en' ? 'hi' : 'en')}
            className="px-3 py-1.5 rounded-lg bg-white text-[#0B3D91] font-bold hover:bg-slate-100 cursor-pointer"
          >
            {lang === 'en' ? 'हिन्दी' : 'English'}
          </button>

          <a
            href="https://sachet.ndma.gov.in/"
            target="_blank"
            rel="noopener noreferrer"
            className="px-2.5 py-1.5 rounded-lg bg-slate-950/70 border border-white/20 text-slate-100 hover:bg-slate-950 font-medium"
          >
            {t.sachetLink}
          </a>
        </div>
      </div>

      <nav className="bg-[#062254] border-t border-white/10">
        <div className="max-w-7xl mx-auto px-4 flex gap-1 overflow-x-auto">
          {[
            { id: 'weather', label: t.navWeather },
            { id: 'status', label: t.navStatus },
            { id: 'admin', label: t.navAdmin, dot: adminLoggedIn },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setPage(tab.id)}
              className={`px-4 py-2.5 text-sm font-semibold border-b-2 whitespace-nowrap cursor-pointer inline-flex items-center gap-2 transition-colors ${
                page === tab.id
                  ? 'border-[#FBBF24] text-white bg-[#0B3D91]'
                  : 'border-transparent text-blue-100 hover:text-white hover:bg-white/5'
              }`}
            >
              {tab.label}
              {tab.dot && (
                <span className="w-2 h-2 rounded-full bg-emerald-400" title="Admin session active" />
              )}
            </button>
          ))}
        </div>
      </nav>
    </header>
  )
}
