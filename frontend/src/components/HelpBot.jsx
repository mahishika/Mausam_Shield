import React, { useEffect, useRef, useState } from 'react'
import { formatRelativeTime, formatShortClock } from '../utils/time'

export default function HelpBot({ t, lang, servedBy = 'api-main', lastSyncAt = '' }) {
  const [query, setQuery] = useState('')
  const [messages, setMessages] = useState([])
  const [loading, setLoading] = useState(false)
  const chatRef = useRef(null)

  const quickPrompts =
    lang === 'hi'
      ? [
          'दिल्ली का मौसम क्या है?',
          'मुंबई चेतावनी',
          'बेंगलुरु AQI',
          'अंतिम अपडेट कब हुआ?',
          'सबसे गर्म शहर',
          'सेवा स्थिति क्या है?',
        ]
      : [
          'New Delhi weather',
          'All warnings',
          'Bengaluru AQI',
          'Last updated',
          'Hottest city',
          'Service status',
        ]

  useEffect(() => {
    if (chatRef.current) {
      chatRef.current.scrollTop = chatRef.current.scrollHeight
    }
  }, [messages, loading])

  async function submitQuery(text) {
    if (!text.trim() || loading) return
    const q = text.trim()
    const nowIso = new Date().toISOString()
    setMessages((prev) => [...prev, { role: 'user', text: q, ts: nowIso }])
    setQuery('')
    setLoading(true)
    try {
      const res = await fetch('/api/bot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: q, lang }),
      })
      const data = await res.json()
      setMessages((prev) => [
        ...prev,
        {
          role: 'bot',
          text: data.answer || data.error || 'Unavailable',
          ts: new Date().toISOString(),
          grounded: Boolean(data.grounded),
          stale: Boolean(data.stale_data),
          servedBy: data.served_by || servedBy,
          updatedAt: data.updated_at || lastSyncAt,
          intent: data.intent || '',
        },
      ])
    } catch {
      setMessages((prev) => [
        ...prev,
        {
          role: 'bot',
          text:
            lang === 'hi'
              ? 'नेटवर्क उपलब्ध नहीं है। कृपया ऑफ़लाइन कैश मौसम देखें।'
              : 'Network unavailable. Please refer to the offline cached weather card.',
          ts: new Date().toISOString(),
          grounded: false,
        },
      ])
    } finally {
      setLoading(false)
    }
  }

  function handleAsk(e) {
    e.preventDefault()
    submitQuery(query)
  }

  return (
    <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-bold uppercase tracking-wide text-[#0B3D91] flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-500" />
            {t.botTitle}
          </h2>
          <p className="text-xs text-slate-600 mt-0.5">{t.botSubtitle}</p>
        </div>
        <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-600">
          {servedBy}
        </span>
      </div>

      <div className="flex flex-wrap gap-1.5 my-3">
        {quickPrompts.map((p) => (
          <button
            key={p}
            type="button"
            disabled={loading}
            onClick={() => submitQuery(p)}
            className="text-[11px] font-medium px-2.5 py-1 rounded-full border border-slate-300 bg-slate-50 hover:bg-blue-50 hover:border-[#0B3D91] hover:text-[#0B3D91] text-slate-800 cursor-pointer transition-colors disabled:opacity-50"
          >
            {p}
          </button>
        ))}
      </div>

      <div
        ref={chatRef}
        className="border border-slate-200 rounded-lg bg-slate-50 p-3 h-56 overflow-y-auto space-y-2.5 text-xs mb-3"
      >
        {messages.length === 0 && (
          <div className="h-full flex flex-col items-center justify-center text-center text-slate-500 px-4 gap-1">
            <div className="font-semibold text-slate-700">
              {lang === 'hi'
                ? 'मुझसे मौसम, AQI, चेतावनी या अंतिम अपडेट पूछें!'
                : 'Ask me in English, Hindi, or Hinglish!'}
            </div>
            <div className="text-[11px]">
              {lang === 'hi'
                ? 'उदाहरण: "दिल्ली का मौसम कैसा है?" · "अंतिम अपडेट कब हुआ?" · "सेवा स्थिति"'
                : 'Try: "Delhi ka mausam" · "Last updated" · "All warnings" · "Service status"'}
            </div>
          </div>
        )}
        {messages.map((m, i) => (
          <div
            key={i}
            className={`ms-fade-up p-2.5 rounded-lg border ${
              m.role === 'user'
                ? 'bg-white border-slate-300 ml-8 shadow-xs'
                : 'bg-blue-50 border-blue-200 mr-6'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-[10px] text-slate-500 uppercase font-semibold">
              <span>{m.role === 'user' ? (lang === 'hi' ? 'आप' : 'You') : 'MausamShield Bot'}</span>
              <span className="font-mono">{formatShortClock(m.ts)}</span>
            </div>
            <div className="text-slate-900 mt-1 leading-relaxed">{m.text}</div>
            {m.role === 'bot' && m.grounded && (
              <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-900 border border-emerald-200">
                  ✓ Verified Grounded
                </span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white border border-slate-200 text-slate-600">
                  {m.servedBy}
                </span>
                {m.updatedAt && (
                  <span className="text-[10px] text-slate-500">
                    · Data: {formatRelativeTime(m.updatedAt, lang)}
                  </span>
                )}
                {m.stale && (
                  <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-amber-100 text-amber-900">
                    STALE (&gt;6h)
                  </span>
                )}
              </div>
            )}
          </div>
        ))}
        {loading && (
          <div className="bg-blue-50 border border-blue-200 rounded-lg p-2.5 mr-16 inline-flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-[#0B3D91] ms-typing-dot" />
            <span className="w-1.5 h-1.5 rounded-full bg-[#0B3D91] ms-typing-dot" style={{ animationDelay: '0.15s' }} />
            <span className="w-1.5 h-1.5 rounded-full bg-[#0B3D91] ms-typing-dot" style={{ animationDelay: '0.3s' }} />
            <span className="text-[11px] text-slate-600 ml-1">
              {lang === 'hi' ? 'सत्यापित डेटा खोज रहे हैं...' : 'Checking verified data...'}
            </span>
          </div>
        )}
      </div>

      <form onSubmit={handleAsk} className="flex gap-2">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t.botPlaceholder}
          className="flex-1 border border-slate-300 rounded-lg px-3 py-2 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-[#0B3D91]"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-4 py-2 bg-[#0B3D91] text-white text-sm font-semibold rounded-lg hover:bg-blue-900 cursor-pointer disabled:opacity-60"
        >
          {t.botSend}
        </button>
      </form>
    </section>
  )
}
