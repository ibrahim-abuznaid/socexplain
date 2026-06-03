/**
 * SSE connection manager for the investigation stream.
 * Uses fetch() + ReadableStream to handle SSE from POST endpoints.
 *
 * Wazuh live stream uses native EventSource (GET endpoint).
 */

const API_BASE = import.meta.env.VITE_API_URL || '/api'

/** Start an investigation for a pre-built scenario. Returns abort function. */
export function startInvestigation({ scenarioId, model, onEvent, onError, onDone }) {
  return _streamInvestigation(`${API_BASE}/investigate`, { scenario_id: scenarioId, model }, onEvent, onError, onDone)
}

/** Start an investigation for a custom pasted alert. Returns abort function. */
export function startCustomInvestigation({ alert, model, onEvent, onError, onDone }) {
  return _streamInvestigation(`${API_BASE}/investigate/custom`, { alert, model }, onEvent, onError, onDone)
}

/** Start an investigation for a live Wazuh alert. Returns abort function. */
export function startLiveInvestigation({ alert, model, onEvent, onError, onDone }) {
  return _streamInvestigation(`${API_BASE}/investigate/live`, { alert, model }, onEvent, onError, onDone)
}

/**
 * Connect to the Wazuh live alert stream (GET /api/live/stream).
 * Uses EventSource for native GET-based SSE.
 *
 * Returns a disconnect function.
 *
 * Callbacks:
 *   onAlert(item)      — called when a new Wazuh alert arrives
 *   onConnected(data)  — called when the SSE connection is established
 *   onError(err)       — called on connection error
 */
export function connectLiveStream({ onAlert, onConnected, onError }) {
  const url = `${API_BASE}/live/stream`
  const es = new EventSource(url)

  es.addEventListener('alert', (e) => {
    try {
      const data = JSON.parse(e.data)
      onAlert(data)
    } catch (_) {}
  })

  es.addEventListener('connected', (e) => {
    try {
      const data = JSON.parse(e.data)
      if (onConnected) onConnected(data)
    } catch (_) {}
  })

  es.onerror = () => {
    if (onError) onError(new Error('Live stream connection error'))
  }

  return () => es.close()
}

/** Fetch the Wazuh live status (connection health + queue stats). */
export async function fetchLiveStatus() {
  const res = await fetch(`${API_BASE}/live/status`)
  if (!res.ok) throw new Error(`Failed to fetch live status: ${res.status}`)
  return res.json()
}

/** Fetch recent live alerts (for reconnect / page refresh). */
export async function fetchRecentAlerts() {
  const res = await fetch(`${API_BASE}/live/recent`)
  if (!res.ok) throw new Error(`Failed to fetch recent alerts: ${res.status}`)
  const data = await res.json()
  return data.alerts || []
}

/** Fetch scenario list. */
export async function fetchScenarios() {
  const res = await fetch(`${API_BASE}/scenarios`)
  if (!res.ok) throw new Error(`Failed to fetch scenarios: ${res.status}`)
  const data = await res.json()
  return data.scenarios
}

/** Fetch all past investigations (lightweight list). */
export async function fetchInvestigations() {
  const res = await fetch(`${API_BASE}/investigations`)
  if (!res.ok) throw new Error(`Failed to fetch investigation history: ${res.status}`)
  const data = await res.json()
  return data.investigations
}

/** Fetch a single investigation's full data (steps + tiers). */
export async function fetchInvestigation(invId) {
  const res = await fetch(`${API_BASE}/investigations/${invId}`)
  if (!res.ok) throw new Error(`Failed to fetch investigation ${invId}: ${res.status}`)
  return res.json()
}

/** Delete an investigation from history. */
export async function deleteInvestigation(invId) {
  const res = await fetch(`${API_BASE}/investigations/${invId}`, { method: 'DELETE' })
  if (!res.ok) throw new Error(`Failed to delete investigation ${invId}: ${res.status}`)
  return res.json()
}

/** Search the public web for OSINT context. */
export async function searchWeb(query, limit = 5) {
  const res = await fetch(`${API_BASE}/search/web`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query, limit }),
  })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(`Search failed: HTTP ${res.status}: ${text}`)
  }
  return res.json()
}

/** List the search providers that the backend will try, in priority order. */
export async function fetchSearchProviders() {
  const res = await fetch(`${API_BASE}/search/providers`)
  if (!res.ok) throw new Error(`Failed to load search providers: ${res.status}`)
  return res.json()
}

/** Fetch curated OSINT pivot links for a single indicator. */
export async function fetchOsintLinks(indicator) {
  const res = await fetch(`${API_BASE}/osint/links?indicator=${encodeURIComponent(indicator)}`)
  if (!res.ok) {
    const text = await res.text()
    throw new Error(`OSINT lookup failed: HTTP ${res.status}: ${text}`)
  }
  return res.json()
}

/** One-stop OSINT lookup: type detection + curated links + optional web search. */
export async function osintLookup(indicator, { includeSearch = false, searchLimit = 5 } = {}) {
  const res = await fetch(`${API_BASE}/osint/lookup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      indicator,
      include_search: includeSearch,
      search_limit: searchLimit,
    }),
  })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(`OSINT lookup failed: HTTP ${res.status}: ${text}`)
  }
  return res.json()
}

/** Extract every recognisable indicator from a blob of text. */
export async function extractIndicators(text) {
  const res = await fetch(`${API_BASE}/osint/extract`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
  })
  if (!res.ok) throw new Error(`Indicator extraction failed: HTTP ${res.status}`)
  return res.json()
}

// ---------------------------------------------------------------------------
// Internal SSE-over-fetch implementation
// ---------------------------------------------------------------------------

function _streamInvestigation(url, body, onEvent, onError, onDone) {
  const controller = new AbortController()

  ;(async () => {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal,
      })

      if (!res.ok) {
        const text = await res.text()
        onError(new Error(`HTTP ${res.status}: ${text}`))
        return
      }

      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break

        buffer += decoder.decode(value, { stream: true })
        const parts = buffer.split('\n\n')
        buffer = parts.pop() // keep incomplete last part

        for (const part of parts) {
          if (!part.trim()) continue
          const parsed = _parseSSEBlock(part)
          if (parsed) {
            onEvent(parsed)
            if (parsed.type === 'done') {
              onDone()
              return
            }
            if (parsed.type === 'error') {
              onError(new Error(parsed.data?.message || 'Unknown server error'))
              return
            }
          }
        }
      }

      onDone()
    } catch (err) {
      if (err.name !== 'AbortError') {
        onError(err)
      }
    }
  })()

  return () => controller.abort()
}

function _parseSSEBlock(block) {
  let eventType = 'message'
  let dataLine = null

  for (const line of block.split('\n')) {
    if (line.startsWith('event: ')) {
      eventType = line.slice(7).trim()
    } else if (line.startsWith('data: ')) {
      dataLine = line.slice(6).trim()
    }
  }

  if (dataLine === null) return null

  try {
    const data = JSON.parse(dataLine)
    return { type: eventType, data }
  } catch {
    return { type: eventType, data: { message: dataLine } }
  }
}
