export function parseIsoDate(iso) {
  if (!iso) return null
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? null : d
}

export function formatRelativeTime(iso, lang = 'en') {
  const d = parseIsoDate(iso)
  if (!d) return lang === 'hi' ? 'अज्ञात' : 'unknown'
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000))
  if (diffSec < 15) return lang === 'hi' ? 'अभी-अभी' : 'just now'
  if (diffSec < 60) return lang === 'hi' ? `${diffSec} से. पहले` : `${diffSec}s ago`
  const diffMin = Math.floor(diffSec / 60)
  if (diffMin < 60) return lang === 'hi' ? `${diffMin} मि. पहले` : `${diffMin}m ago`
  const diffHr = Math.floor(diffMin / 60)
  if (diffHr < 24) {
    const rem = diffMin % 60
    return lang === 'hi'
      ? `${diffHr} घं ${rem} मि पहले`
      : `${diffHr}h ${rem}m ago`
  }
  const diffDay = Math.floor(diffHr / 24)
  return lang === 'hi' ? `${diffDay} दिन पहले` : `${diffDay}d ago`
}

export function formatIST(iso) {
  const d = parseIsoDate(iso)
  if (!d) return iso || '—'
  try {
    return (
      d.toLocaleString('en-IN', {
        timeZone: 'Asia/Kolkata',
        day: '2-digit',
        month: 'short',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: true,
      }) + ' IST'
    )
  } catch {
    return iso
  }
}

export function formatShortClock(iso) {
  const d = parseIsoDate(iso)
  if (!d) return iso || '—'
  try {
    return d.toLocaleTimeString('en-IN', {
      timeZone: 'Asia/Kolkata',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    })
  } catch {
    return iso
  }
}
