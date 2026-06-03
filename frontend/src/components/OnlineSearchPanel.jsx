import { useEffect, useMemo, useState } from 'react'
import {
  Copy,
  ExternalLink,
  Globe2,
  Loader,
  Lock,
  Search,
  Sparkles,
} from 'lucide-react'
import { fetchOsintLinks, osintLookup, searchWeb } from '../api/sse.js'

// ─── Indicator helpers (mirror app/osint.py for the most common types) ─────

const _IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/
const _SHA256_RE = /^[A-Fa-f0-9]{64}$/
const _SHA1_RE = /^[A-Fa-f0-9]{40}$/
const _MD5_RE = /^[A-Fa-f0-9]{32}$/
const _CVE_RE = /^CVE-\d{4}-\d{4,7}$/i
const _MITRE_RE = /^T\d{4}(?:\.\d{3})?$/i
const _DOMAIN_RE = /^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$/

function detectType(value) {
  const s = (value || '').trim()
  if (!s) return 'unknown'
  if (_IPV4_RE.test(s)) return 'ip'
  if (_CVE_RE.test(s)) return 'cve'
  if (_MITRE_RE.test(s)) return 'mitre'
  if (_SHA256_RE.test(s)) return 'sha256'
  if (_SHA1_RE.test(s)) return 'sha1'
  if (_MD5_RE.test(s)) return 'md5'
  if (_DOMAIN_RE.test(s)) return 'domain'
  return 'unknown'
}

const TYPE_LABELS = {
  ip: 'IP',
  ipv6: 'IPv6',
  domain: 'Domain',
  url: 'URL',
  email: 'Email',
  sha256: 'SHA-256',
  sha1: 'SHA-1',
  md5: 'MD5',
  cve: 'CVE',
  mitre: 'MITRE',
  unknown: 'Free text',
}

function buildIndicators(alertData) {
  if (!alertData) return []
  const out = []
  const seen = new Set()
  const push = (value) => {
    if (!value) return
    const v = String(value).trim()
    if (!v || seen.has(v.toLowerCase())) return
    const type = detectType(v)
    if (type === 'unknown') return
    seen.add(v.toLowerCase())
    out.push({ value: v, type })
  }
  push(alertData.source_ip)
  push(alertData.target_host)
  return out
}

function buildSuggestions(alertData) {
  if (!alertData) return []
  return [
    alertData.source_ip && `${alertData.source_ip} threat intelligence`,
    alertData.type && `${alertData.type} detection response`,
    alertData.target_host && `${alertData.target_host} ${alertData.type || 'security alert'}`,
  ].filter(Boolean)
}

const PROVIDER_LABEL = {
  brave: 'Brave',
  tavily: 'Tavily',
  serper: 'Serper / Google',
  duckduckgo: 'DuckDuckGo',
  duckduckgo_lite: 'DuckDuckGo Lite',
  wikipedia: 'Wikipedia',
}

function ProviderBadge({ provider }) {
  if (!provider) return null
  const label = PROVIDER_LABEL[provider] || provider
  return (
    <span className="rounded-full border border-soc-accent/30 bg-soc-accent/10 px-2 py-0.5 text-[10px] font-semibold text-soc-accent">
      via {label}
    </span>
  )
}

function IndicatorTypeBadge({ type }) {
  return (
    <span className="rounded-full border border-soc-border bg-soc-bg px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide text-soc-muted">
      {TYPE_LABELS[type] || type}
    </span>
  )
}

// ─── Sub-component: one-click OSINT pivot for a single indicator ───────────

function IndicatorCard({ indicator, autoLoad = false }) {
  const [data, setData] = useState(null)
  const [status, setStatus] = useState('idle')
  const [error, setError] = useState('')

  async function load() {
    setStatus('loading')
    setError('')
    try {
      const res = await fetchOsintLinks(indicator.value)
      setData(res)
      setStatus('done')
    } catch (err) {
      setError(err.message || 'Lookup failed.')
      setStatus('error')
    }
  }

  useEffect(() => {
    if (autoLoad && status === 'idle') load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoLoad, indicator.value])

  return (
    <div className="rounded-xl border border-soc-border bg-soc-bg/40 p-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <IndicatorTypeBadge type={indicator.type} />
            <span className="truncate font-mono text-xs text-soc-text">{indicator.value}</span>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <button
            onClick={() => navigator.clipboard?.writeText(indicator.value)}
            title="Copy value"
            className="rounded-md border border-soc-border bg-soc-surface p-1 text-soc-muted transition-colors hover:text-soc-text"
          >
            <Copy size={11} />
          </button>
          {status === 'idle' && (
            <button
              onClick={load}
              className="rounded-md border border-soc-accent/30 bg-soc-accent/10 px-2 py-1 text-[10px] font-medium text-soc-accent hover:bg-soc-accent/20"
            >
              OSINT pivots
            </button>
          )}
        </div>
      </div>

      {status === 'loading' && (
        <div className="mt-2 flex items-center gap-2 text-[11px] text-soc-muted">
          <Loader size={12} className="animate-spin" /> Resolving curated sources…
        </div>
      )}

      {error && (
        <div className="mt-2 rounded-md border border-soc-high/20 bg-soc-high/10 p-2 text-[11px] text-soc-high">
          {error}
        </div>
      )}

      {data?.links?.length > 0 && (
        <ul className="mt-2 grid gap-1.5 sm:grid-cols-2">
          {data.links.map(link => (
            <li key={link.url}>
              <a
                href={link.url}
                target="_blank"
                rel="noreferrer"
                className="group flex items-start justify-between gap-2 rounded-lg border border-soc-border/80 bg-soc-surface/70 p-2 transition-colors hover:border-soc-accent/50 hover:bg-soc-accent/5"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="text-xs font-medium text-soc-text">{link.name}</span>
                    {link.requires_account && (
                      <Lock size={9} className="text-soc-muted" title="Requires free account" />
                    )}
                  </div>
                  <p className="mt-0.5 line-clamp-2 text-[11px] leading-snug text-soc-muted">
                    {link.description}
                  </p>
                </div>
                <ExternalLink size={11} className="mt-0.5 shrink-0 text-soc-muted group-hover:text-soc-accent" />
              </a>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

// ─── Main panel ────────────────────────────────────────────────────────────

export default function OnlineSearchPanel({ alertData }) {
  const indicators = useMemo(() => buildIndicators(alertData), [alertData])
  const suggestions = useMemo(() => buildSuggestions(alertData), [alertData])
  const [query, setQuery] = useState(suggestions[0] || '')
  const [results, setResults] = useState([])
  const [providerUrl, setProviderUrl] = useState('')
  const [provider, setProvider] = useState(null)
  const [providersTried, setProvidersTried] = useState([])
  const [status, setStatus] = useState('idle')
  const [error, setError] = useState('')
  const [smartIndicator, setSmartIndicator] = useState(null)

  async function runSearch(nextQuery = query) {
    const trimmed = (nextQuery || '').trim()
    if (!trimmed) {
      setError('Enter an indicator, CVE, malware name, command, or question.')
      return
    }
    setQuery(trimmed)
    setStatus('loading')
    setError('')
    setSmartIndicator(null)

    // If the query is itself a recognisable indicator, run the combined lookup
    // so we get both curated links AND search results in one call.
    const detected = detectType(trimmed)
    try {
      if (detected !== 'unknown') {
        const data = await osintLookup(trimmed, { includeSearch: true, searchLimit: 5 })
        const search = data.search || {}
        setResults(search.results || [])
        setProvider(search.provider || null)
        setProvidersTried(search.providers_tried || [])
        setProviderUrl(search.url || '')
        setSmartIndicator({ value: data.indicator, type: data.type, links: data.links })
        if (search.error) setError(search.error)
      } else {
        const data = await searchWeb(trimmed, 5)
        setResults(data.results || [])
        setProvider(data.provider || null)
        setProvidersTried(data.providers_tried || [])
        setProviderUrl(data.url || '')
        if (data.error) setError(data.error)
      }
      setStatus('done')
    } catch (err) {
      setStatus('error')
      setError(err.message || 'Search failed.')
      setResults([])
      setProviderUrl('')
      setProvider(null)
      setProvidersTried([])
    }
  }

  return (
    <div className="overflow-hidden rounded-2xl border border-soc-border bg-soc-surface/40">
      <div className="flex items-center justify-between gap-3 border-b border-soc-border px-4 py-3">
        <div className="flex items-center gap-2">
          <Globe2 size={15} className="text-soc-accent" />
          <div>
            <div className="text-sm font-medium text-soc-text">Online OSINT workspace</div>
            <div className="text-xs text-soc-muted">
              Curated pivots + multi-provider web search. No API key required.
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <ProviderBadge provider={provider} />
          {providerUrl && (
            <a
              href={providerUrl}
              target="_blank"
              rel="noreferrer"
              className="flex items-center gap-1 text-xs text-soc-accent hover:underline"
            >
              Open search <ExternalLink size={11} />
            </a>
          )}
        </div>
      </div>

      <div className="space-y-4 p-4">
        {/* ── Indicator pivot strip ────────────────────────────────── */}
        {indicators.length > 0 && (
          <section>
            <div className="mb-2 flex items-center gap-2">
              <Sparkles size={12} className="text-soc-accent" />
              <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-soc-muted">
                One-click OSINT pivots from this alert
              </span>
            </div>
            <div className="space-y-2">
              {indicators.map(ind => (
                <IndicatorCard key={`${ind.type}:${ind.value}`} indicator={ind} autoLoad={true} />
              ))}
            </div>
          </section>
        )}

        {/* ── Free-form search ─────────────────────────────────────── */}
        <section>
          <div className="mb-2 flex items-center gap-2">
            <Search size={12} className="text-soc-accent" />
            <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-soc-muted">
              Web search
            </span>
          </div>

          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              runSearch()
            }}
          >
            <input
              value={query}
              onChange={e => setQuery(e.target.value)}
              className="soc-input flex-1 text-xs"
              placeholder="Search an IP, domain, hash, CVE, malware family..."
            />
            <button
              type="submit"
              disabled={status === 'loading'}
              className="flex items-center gap-1.5 rounded-xl border border-soc-accent/30 bg-soc-accent/15 px-3 py-2 text-xs text-soc-accent transition-colors hover:bg-soc-accent/25 disabled:opacity-60"
            >
              {status === 'loading' ? (
                <Loader size={12} className="animate-spin" />
              ) : (
                <Search size={12} />
              )}
              Search
            </button>
          </form>

          {suggestions.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-2">
              {suggestions.map(item => (
                <button
                  key={item}
                  type="button"
                  onClick={() => runSearch(item)}
                  className="rounded-full border border-soc-border bg-soc-bg px-2.5 py-1 text-[11px] text-soc-muted transition-colors hover:border-soc-accent/50 hover:text-soc-text"
                >
                  {item}
                </button>
              ))}
            </div>
          )}
        </section>

        {error && (
          <div className="rounded-xl border border-soc-high/20 bg-soc-high/10 p-2 text-xs text-soc-high">
            {error}
            {providersTried.length > 0 && (
              <div className="mt-1 text-[11px] text-soc-high/80">
                Tried: {providersTried.map(p => `${p.name}:${p.status}`).join(', ')}
              </div>
            )}
          </div>
        )}

        {smartIndicator?.links?.length > 0 && (
          <section>
            <div className="mb-2 flex items-center gap-2">
              <Sparkles size={12} className="text-soc-accent" />
              <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-soc-muted">
                Pivots for "{smartIndicator.value}" ({TYPE_LABELS[smartIndicator.type] || smartIndicator.type})
              </span>
            </div>
            <ul className="grid gap-1.5 sm:grid-cols-2">
              {smartIndicator.links.map(link => (
                <li key={link.url}>
                  <a
                    href={link.url}
                    target="_blank"
                    rel="noreferrer"
                    className="group flex items-start justify-between gap-2 rounded-lg border border-soc-border/80 bg-soc-surface/70 p-2 transition-colors hover:border-soc-accent/50 hover:bg-soc-accent/5"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs font-medium text-soc-text">{link.name}</span>
                        {link.requires_account && (
                          <Lock size={9} className="text-soc-muted" title="Requires free account" />
                        )}
                      </div>
                      <p className="mt-0.5 line-clamp-2 text-[11px] leading-snug text-soc-muted">
                        {link.description}
                      </p>
                    </div>
                    <ExternalLink size={11} className="mt-0.5 shrink-0 text-soc-muted group-hover:text-soc-accent" />
                  </a>
                </li>
              ))}
            </ul>
          </section>
        )}

        {status === 'done' && results.length === 0 && !error && (
          <div className="rounded-xl border border-soc-border bg-soc-bg/60 p-3 text-xs text-soc-muted">
            No public results found. Try a broader query or use the OSINT pivots above.
          </div>
        )}

        {results.length > 0 && (
          <section className="space-y-2">
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-soc-muted">
                Results
              </span>
              <ProviderBadge provider={provider} />
            </div>
            {results.map(result => (
              <a
                key={result.url}
                href={result.url}
                target="_blank"
                rel="noreferrer"
                className="block rounded-2xl border border-soc-border bg-soc-bg/60 p-3 transition-colors hover:border-soc-accent/50"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="text-sm font-medium leading-snug text-soc-text">
                    {result.title || result.url}
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {result.source && result.source !== provider && (
                      <span className="rounded-full border border-soc-border bg-soc-surface px-1.5 py-0.5 text-[9px] uppercase text-soc-muted">
                        {result.source}
                      </span>
                    )}
                    <ExternalLink size={12} className="mt-0.5 text-soc-muted" />
                  </div>
                </div>
                {result.snippet && (
                  <div className="mt-1 text-xs leading-relaxed text-soc-muted">{result.snippet}</div>
                )}
                <div className="mt-2 truncate text-[11px] text-soc-accent/80">{result.url}</div>
              </a>
            ))}
          </section>
        )}

        <div className="text-[11px] text-soc-muted/70">
          Web results are supporting context only. Rely on local telemetry and agent evidence
          for the final conclusion.
        </div>
      </div>
    </div>
  )
}
