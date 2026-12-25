import React from 'react'

export default function WarningsPanel({ t, lang, warnings, publicKeyFingerprint }) {
  const sevColors = {
    red: 'border-l-red-700 bg-red-50',
    orange: 'border-l-amber-600 bg-amber-50',
    yellow: 'border-l-yellow-500 bg-yellow-50',
  }

  return (
    <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2 mb-3">
        <h2 className="text-sm font-bold uppercase tracking-wide text-[#0B3D91]">
          {t.warningsTitle}
        </h2>
        {publicKeyFingerprint && (
          <span className="text-[11px] font-mono text-slate-600 bg-slate-100 px-2 py-0.5 rounded-full border border-slate-200">
            Ed25519 Key: {publicKeyFingerprint}
          </span>
        )}
      </div>

      {warnings.length === 0 ? (
        <p className="text-sm text-slate-600">No active warnings.</p>
      ) : (
        <div className="space-y-3">
          {warnings.map((w) => (
            <article
              key={w.id}
              className={`border border-slate-200 border-l-4 rounded-lg p-3 ${
                sevColors[w.severity] || 'border-l-slate-500 bg-slate-50'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-bold text-sm text-slate-900">
                  {w.city} — {lang === 'hi' ? w.title_hi : w.title_en}
                </div>
                <span
                  className={`text-[11px] font-bold px-2 py-0.5 rounded border ${
                    w.verified
                      ? 'bg-emerald-700 text-white border-emerald-800'
                      : 'bg-red-700 text-white border-red-800'
                  }`}
                >
                  {w.verified ? t.verifiedBadge : t.unverifiedBadge}
                </span>
              </div>
              <p className="text-xs text-slate-800 mt-1.5">
                {lang === 'hi' ? w.body_hi : w.body_en}
              </p>
              <div className="text-[11px] text-slate-600 mt-2 flex flex-wrap gap-x-4 gap-y-1">
                <span>
                  {t.source}: {w.source}
                </span>
                <span>
                  {t.issued}: {w.issued_at}
                </span>
                <span className="font-mono">Ed25519: {w.signature_short}</span>
              </div>
              {w.signature && (
                <details className="mt-2 text-[11px] bg-white/80 border border-slate-200 rounded p-2">
                  <summary className="cursor-pointer font-semibold text-slate-700">
                    Inspect Ed25519 Signed Payload
                  </summary>
                  <pre className="mt-1 overflow-x-auto font-mono text-[10px] text-slate-700">
                    {JSON.stringify({ payload: w.payload, signature: w.signature }, null, 2)}
                  </pre>
                </details>
              )}
            </article>
          ))}
        </div>
      )}
    </section>
  )
}
