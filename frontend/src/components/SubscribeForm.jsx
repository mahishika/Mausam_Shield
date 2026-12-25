import React, { useState } from 'react'

export default function SubscribeForm({ t, lang, cities }) {
  const [contact, setContact] = useState('')
  const [city, setCity] = useState('New Delhi')
  const [feedback, setFeedback] = useState('')

  async function handleSubmit(e) {
    e.preventDefault()
    setFeedback('')
    try {
      const res = await fetch('/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ channel: 'telegram', contact, city, lang }),
      })
      const data = await res.json()
      if (res.ok) {
        setFeedback(
          lang === 'hi'
            ? `${city} के लिए सदस्यता सुरक्षित (एन्क्रिप्टेड) रूप से दर्ज की गई।`
            : `Subscribed securely (encrypted at rest) for ${city}.`
        )
        setContact('')
      } else {
        setFeedback(data.error || 'Subscription failed')
      }
    } catch {
      setFeedback('Network error while subscribing')
    }
  }

  return (
    <section className="bg-white border border-slate-300 rounded-xl p-4 shadow-xs">
      <h2 className="text-sm font-bold uppercase tracking-wide text-[#0B3D91]">
        {t.subscribeTitle}
      </h2>
      <p className="text-xs text-slate-600 mt-0.5 mb-3">{t.subscribeHint}</p>
      <form onSubmit={handleSubmit} className="space-y-2">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
          <input
            type="text"
            value={contact}
            onChange={(e) => setContact(e.target.value)}
            placeholder={t.subscribeContactPlaceholder}
            required
            className="sm:col-span-2 border border-slate-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-[#0B3D91]"
          />
          <select
            value={city}
            onChange={(e) => setCity(e.target.value)}
            className="border border-slate-300 rounded-lg px-2 py-2 text-sm bg-white"
          >
            {(cities.length ? cities : [{ city: 'New Delhi' }]).map((c) => (
              <option key={c.city} value={c.city}>
                {c.city}
              </option>
            ))}
          </select>
        </div>
        <button
          type="submit"
          className="px-4 py-2 bg-[#D97706] text-white text-sm font-semibold rounded-lg hover:bg-amber-700 cursor-pointer"
        >
          {t.subscribeBtn}
        </button>
      </form>
      {feedback && (
        <p className="text-xs font-medium text-emerald-800 mt-2">{feedback}</p>
      )}
    </section>
  )
}
