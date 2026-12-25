const CACHE_KEY = 'mausam_shield_offline_cache_v1'

export function saveOfflineCache(key, data) {
  try {
    const existing = JSON.parse(localStorage.getItem(CACHE_KEY) || '{}')
    existing[key] = { data, savedAt: new Date().toISOString() }
    localStorage.setItem(CACHE_KEY, JSON.stringify(existing))
  } catch {
    // ignore storage quota errors
  }
}

export function loadOfflineCache(key) {
  try {
    const existing = JSON.parse(localStorage.getItem(CACHE_KEY) || '{}')
    return existing[key]?.data || null
  } catch {
    return null
  }
}

export async function fetchWithOfflineFallback(url, cacheKey) {
  try {
    const res = await fetch(url)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    saveOfflineCache(cacheKey, data)
    return { data, fromCache: false }
  } catch {
    const cached = loadOfflineCache(cacheKey)
    if (cached) return { data: cached, fromCache: true }
    throw new Error('Network unavailable and no offline cache present')
  }
}
