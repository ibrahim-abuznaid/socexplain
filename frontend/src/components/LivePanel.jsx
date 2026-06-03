/**
 * LivePanel — Wazuh SIEM live alert stream panel.
 *
 * Three states:
 *  1. Demo mode  — Wazuh not configured but alerts received via simulate.py
 *  2. Live mode  — Wazuh configured and streaming real alerts
 *  3. Idle       — Nothing configured, no alerts yet (listening)
 *
 * New alerts arrive at the TOP, slide in with a colour flash, keep a glowing
 * ring + "NEW" badge until acknowledged, and raise a banner so the presenter
 * can always tell exactly what just fired.
 */
import { useEffect, useState, useRef, useCallback } from 'react'
import { Activity, Wifi, WifiOff, Shield, RefreshCw, Zap, Terminal, CheckCircle2, Trash2 } from 'lucide-react'
import { connectLiveStream, fetchLiveStatus, fetchRecentAlerts } from '../api/sse.js'

const SEVERITY_COLORS = {
  critical: 'text-soc-critical bg-soc-critical/10 border-soc-critical/30',
  high:     'text-soc-high bg-soc-high/10 border-soc-high/30',
  medium:   'text-soc-medium bg-soc-medium/10 border-soc-medium/30',
  low:      'text-soc-low bg-soc-low/10 border-soc-low/30',
}

const SEVERITY_DOT = {
  critical: 'bg-soc-critical',
  high:     'bg-soc-high',
  medium:   'bg-soc-medium',
  low:      'bg-soc-low',
}

function SeverityBadge({ severity }) {
  const color = SEVERITY_COLORS[severity] || SEVERITY_COLORS.medium
  return (
    <span className={`text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border ${color}`}>
      {severity}
    </span>
  )
}

function MitreTags({ ids = [] }) {
  if (!ids.length) return null
  return (
    <div className="flex flex-wrap gap-1 mt-1.5">
      {ids.slice(0, 3).map(id => (
        <span key={id} className="text-[9px] font-mono bg-soc-bg border border-soc-border text-soc-muted px-1 py-0.5 rounded">
          {id}
        </span>
      ))}
      {ids.length > 3 && (
        <span className="text-[9px] text-soc-muted/60">+{ids.length - 3}</span>
      )}
    </div>
  )
}

function LiveAlertItem({ item, onInvestigate, isInQueue, isNew }) {
  const { alert, wazuh_meta } = item
  const dot = SEVERITY_DOT[alert.severity] || SEVERITY_DOT.medium

  const base =
    isInQueue
      ? 'border-soc-accent/30 bg-soc-accent/5 cursor-default'
      : isNew
        ? 'border-soc-accent bg-soc-accent/5 cursor-pointer soc-alert-in soc-alert-glow'
        : 'border-soc-border hover:border-soc-accent/50 cursor-pointer bg-soc-bg'

  return (
    <div
      className={`border rounded-lg p-3 transition-colors group ${base}`}
      onClick={() => !isInQueue && onInvestigate(item)}
    >
      <div className="flex items-start gap-2.5">
        <div className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${dot} ${isInQueue ? '' : 'animate-pulse'}`} />
        <div className="flex-1 min-w-0">
          <div className="flex items-start justify-between gap-2 mb-1">
            <span className="text-xs font-semibold text-soc-text leading-tight line-clamp-2">
              {alert.type}
            </span>
            <div className="flex items-center gap-1 shrink-0">
              {isNew && !isInQueue && (
                <span className="text-[9px] font-bold uppercase tracking-wider bg-soc-accent text-white px-1.5 py-0.5 rounded-full animate-pulse">
                  New
                </span>
              )}
              <SeverityBadge severity={alert.severity} />
            </div>
          </div>

          <div className="text-[10px] text-soc-muted space-y-0.5">
            <div className="flex items-center gap-1 font-mono">
              <span className="text-soc-muted/50">src</span>
              <span className="text-soc-text">{alert.source_ip}</span>
              <span className="text-soc-muted/40">→</span>
              <span className="text-soc-text truncate">{alert.target_host}</span>
            </div>
            {alert.target_user && alert.target_user !== 'unknown' && (
              <div className="font-mono">
                <span className="text-soc-muted/50">user </span>
                <span className="text-soc-text">{alert.target_user}</span>
              </div>
            )}
          </div>

          {wazuh_meta?.mitre_ids?.length > 0 && (
            <MitreTags ids={wazuh_meta.mitre_ids} />
          )}
        </div>
      </div>

      {isInQueue ? (
        <div className="mt-2 flex items-center gap-1 text-[10px] text-soc-accent/70">
          <CheckCircle2 size={10} />
          <span>Added to investigation queue</span>
        </div>
      ) : (
        <div className={`mt-2 transition-opacity ${isNew ? 'opacity-100' : 'opacity-0 group-hover:opacity-100'}`}>
          <button className="w-full text-[10px] font-medium text-soc-accent border border-soc-accent/30 rounded py-1 hover:bg-soc-accent/10 transition-colors">
            Investigate this alert →
          </button>
        </div>
      )}
    </div>
  )
}

function NewAlertBanner({ count, onAcknowledge }) {
  return (
    <button
      onClick={onAcknowledge}
      className="mx-3 mt-3 flex items-center gap-2 rounded-lg border border-soc-accent/50 bg-soc-accent/15 px-3 py-2 text-left hover:bg-soc-accent/20 transition-colors soc-alert-glow"
    >
      <Zap size={14} className="text-soc-accent animate-pulse shrink-0" />
      <span className="text-xs font-semibold text-soc-accent">
        {count} new alert{count !== 1 ? 's' : ''} just arrived
      </span>
      <span className="ml-auto text-[10px] text-soc-accent/70 whitespace-nowrap">newest on top ↑</span>
    </button>
  )
}

function DemoBanner({ alertCount }) {
  return (
    <div className="mx-3 mt-3 p-3 rounded-lg border border-soc-accent/20 bg-soc-accent/5">
      <div className="flex items-center gap-2 mb-1.5">
        <Terminal size={13} className="text-soc-accent" />
        <span className="text-xs font-semibold text-soc-accent">Demo mode active</span>
        <span className="text-[10px] bg-soc-accent/15 text-soc-accent px-1.5 py-0.5 rounded-full font-bold">
          {alertCount} alert{alertCount !== 1 ? 's' : ''}
        </span>
      </div>
      <p className="text-[10px] text-soc-muted leading-relaxed">
        Alerts fired via <code className="bg-soc-bg px-1 rounded font-mono">simulate.py</code>.
        Click any alert to run a full AI investigation using scenario log data.
      </p>
    </div>
  )
}

function ListeningState() {
  return (
    <div className="flex flex-col items-center justify-center p-6 gap-4">
      <div className="relative w-14 h-14 flex items-center justify-center">
        <span className="absolute inline-flex h-full w-full rounded-full bg-soc-accent/20 animate-ping" />
        <span className="relative inline-flex w-14 h-14 rounded-full bg-soc-surface border border-soc-accent/30 items-center justify-center">
          <Activity size={22} className="text-soc-accent/80" />
        </span>
      </div>
      <div className="text-center space-y-2">
        <p className="text-xs font-semibold text-soc-text">Listening for live alerts…</p>
        <p className="text-[10px] text-soc-muted/70 leading-relaxed max-w-48">
          Fire one and it appears here instantly, highlighted as new.
        </p>
        <code className="block text-[10px] bg-soc-bg border border-soc-border rounded-md px-3 py-2 text-soc-accent font-mono text-center">
          double-click&nbsp; fire-alert.bat
        </code>
        <p className="text-[10px] text-soc-muted/40">
          or&nbsp; <span className="font-mono">python wazuh/simulate.py</span>
        </p>
      </div>
    </div>
  )
}

export default function LivePanel({ onLiveAlert, investigatedAlertIds = [] }) {
  const [connected, setConnected] = useState(false)
  const [wazuhConfigured, setWazuhConfigured] = useState(null)
  const [statusDetail, setStatusDetail] = useState(null)
  const [alerts, setAlerts] = useState([])
  const [newIds, setNewIds] = useState(() => new Set())
  const newCount = newIds.size  // always matches the highlighted alerts
  const disconnectRef = useRef(null)
  // ids the user has cleared away — the poll must not re-add these
  const dismissedRef = useRef(new Set())

  const isDemoMode = !wazuhConfigured && alerts.length > 0

  const markNew = useCallback((ids) => {
    setNewIds(prev => {
      const next = new Set(prev)
      ids.forEach(id => next.add(id))
      return next
    })
  }, [])

  // ── Status + recent alerts on mount ────────────────────────────────────
  // Note: recent alerts are loaded as history but NOT flagged "new", so the
  // only items that light up are the ones fired while the panel is open.
  useEffect(() => {
    fetchLiveStatus()
      .then(s => { setWazuhConfigured(s.wazuh_configured); setStatusDetail(s) })
      .catch(() => setWazuhConfigured(false))

    fetchRecentAlerts()
      .then(recent => { if (recent.length > 0) setAlerts(recent) })
      .catch(() => {})
  }, [])

  // ── SSE connection (only when Wazuh is configured) ─────────────────────
  useEffect(() => {
    if (wazuhConfigured === null || !wazuhConfigured) return

    const disconnect = connectLiveStream({
      onConnected: () => setConnected(true),
      onAlert: (item) => {
        const id = item.alert?.id
        if (id && dismissedRef.current.has(id)) return
        setAlerts(prev => {
          if (prev.some(a => a.alert?.id === id)) return prev
          return [item, ...prev].slice(0, 50)
        })
        if (id) markNew([id])
      },
      onError: () => setConnected(false),
    })
    disconnectRef.current = disconnect
    return () => { disconnect(); setConnected(false) }
  }, [wazuhConfigured, markNew])

  // ── Poll for new alerts in demo mode (simulate.py fires while open) ─────
  useEffect(() => {
    if (wazuhConfigured) return // SSE handles it in real mode
    const poll = setInterval(() => {
      fetchRecentAlerts()
        .then(recent => {
          if (!recent.length) return
          setAlerts(prev => {
            const existingIds = new Set(prev.map(a => a.alert?.id))
            const fresh = recent.filter(a => {
              const id = a.alert?.id
              return id && !existingIds.has(id) && !dismissedRef.current.has(id)
            })
            if (!fresh.length) return prev
            markNew(fresh.map(a => a.alert?.id).filter(Boolean))
            return [...fresh, ...prev].slice(0, 50)
          })
        })
        .catch(() => {})
    }, 2000)
    return () => clearInterval(poll)
  }, [wazuhConfigured, markNew])

  const handleInvestigate = useCallback((item) => {
    if (!onLiveAlert) return
    onLiveAlert(item)
    const id = item.alert?.id
    setNewIds(prev => {
      if (!prev.has(id)) return prev
      const next = new Set(prev)
      next.delete(id)
      return next
    })
  }, [onLiveAlert])

  const handleAcknowledge = useCallback(() => {
    setNewIds(new Set())
  }, [])

  const handleClear = useCallback(() => {
    // remember the cleared alerts so the poll doesn't re-add them
    setAlerts(prev => {
      prev.forEach(a => { if (a.alert?.id) dismissedRef.current.add(a.alert.id) })
      return []
    })
    setNewIds(new Set())
  }, [])

  const handleRefresh = useCallback(() => {
    fetchLiveStatus()
      .then(s => { setWazuhConfigured(s.wazuh_configured); setStatusDetail(s) })
      .catch(() => setWazuhConfigured(false))
  }, [])

  return (
    <div className="flex flex-col">

      {/* ── Header ─────────────────────────────────────────────────────── */}
      <div className="flex items-center justify-between px-3 py-2.5 border-b border-soc-border shrink-0">
        <div className="flex items-center gap-2">
          <Activity
            size={14}
            className={connected ? 'text-green-400' : isDemoMode ? 'text-soc-accent' : 'text-soc-muted'}
          />
          <span className="text-xs font-semibold text-soc-text">Live Alerts</span>

          {connected && (
            <span className="flex items-center gap-1 text-[10px] text-green-400">
              <span className="w-1.5 h-1.5 rounded-full bg-green-400 animate-pulse" />
              wazuh
            </span>
          )}
          {isDemoMode && !connected && (
            <span className="flex items-center gap-1 text-[10px] text-soc-accent">
              <span className="w-1.5 h-1.5 rounded-full bg-soc-accent animate-pulse" />
              demo
            </span>
          )}
          {newCount > 0 && (
            <span className="text-[10px] bg-soc-accent text-white px-1.5 py-0.5 rounded-full font-bold animate-pulse">
              {newCount} new
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          {alerts.length > 0 && (
            <button onClick={handleClear} className="text-soc-muted hover:text-soc-critical transition-colors" title="Clear list">
              <Trash2 size={12} />
            </button>
          )}
          <button onClick={handleRefresh} className="text-soc-muted hover:text-soc-text transition-colors" title="Refresh status">
            <RefreshCw size={12} />
          </button>
          {connected
            ? <Wifi size={12} className="text-green-400" />
            : <WifiOff size={12} className="text-soc-muted/40" />
          }
        </div>
      </div>

      {/* ── New-alert banner (the unmistakable "something just fired" cue) ─ */}
      {newCount > 0 && <NewAlertBanner count={newCount} onAcknowledge={handleAcknowledge} />}

      {/* ── Demo mode banner ───────────────────────────────────────────── */}
      {isDemoMode && newCount === 0 && <DemoBanner alertCount={alerts.length} />}

      {/* ── Wazuh status bar (real mode) ──────────────────────────────── */}
      {wazuhConfigured && statusDetail && (
        <div className="mx-3 mt-2 px-2.5 py-1.5 rounded-lg bg-soc-bg border border-soc-border">
          <div className="flex items-center justify-between text-[10px] text-soc-muted">
            <span className="flex items-center gap-1.5">
              <Shield size={10} className="text-green-400" />
              <span className="text-green-400">Wazuh connected</span>
            </span>
            <span>{statusDetail.recent_count} queued</span>
          </div>
        </div>
      )}

      {/* ── Alert list ────────────────────────────────────────────────── */}
      {alerts.length > 0 ? (
        <div className="p-3 space-y-2">
          <div className="text-[10px] text-soc-muted/60 pb-1">
            {alerts.length} alert{alerts.length !== 1 ? 's' : ''} — click to investigate
          </div>
          {alerts.map((item, i) => (
            <LiveAlertItem
              key={item.alert?.id || i}
              item={item}
              onInvestigate={handleInvestigate}
              isInQueue={investigatedAlertIds.includes(`live-${item.alert?.id}`)}
              isNew={newIds.has(item.alert?.id)}
            />
          ))}
        </div>
      ) : (
        /* ── Listening / empty state ────────────────────────────────── */
        <ListeningState />
      )}
    </div>
  )
}
