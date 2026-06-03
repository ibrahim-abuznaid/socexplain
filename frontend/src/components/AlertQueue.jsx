import { CheckCircle, Clock, AlertCircle, Loader, Square, Trash2 } from 'lucide-react'

const SEVERITY_DOT = {
  critical: 'bg-soc-critical',
  high: 'bg-soc-high',
  medium: 'bg-soc-medium',
  low: 'bg-soc-low',
}

const STATUS_CONFIG = {
  queued: {
    icon: <Clock size={11} className="text-soc-muted" />,
    label: 'Queued',
    className: 'border-soc-border bg-soc-border/40 text-soc-muted',
  },
  investigating: {
    icon: <Loader size={11} className="text-soc-accent animate-spin" />,
    label: 'Running',
    className: 'border-soc-accent/30 bg-soc-accent/10 text-soc-accent',
  },
  done: {
    icon: <CheckCircle size={11} className="text-soc-low" />,
    label: 'Ready',
    className: 'border-soc-low/30 bg-soc-low/10 text-soc-low',
  },
  stopped: {
    icon: <Square size={11} className="text-soc-muted" fill="currentColor" />,
    label: 'Stopped',
    className: 'border-soc-border bg-soc-border/40 text-soc-muted',
  },
  error: {
    icon: <AlertCircle size={11} className="text-soc-critical" />,
    label: 'Error',
    className: 'border-soc-critical/30 bg-soc-critical/10 text-soc-critical',
  },
}

function formatRelativeTime(isoString) {
  if (!isoString) return ''
  try {
    const diff = Date.now() - new Date(isoString).getTime()
    if (diff < 60_000) return 'just now'
    if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`
    if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`
    return `${Math.floor(diff / 86_400_000)}d ago`
  } catch {
    return ''
  }
}

export default function AlertQueue({ alerts, activeAlertId, onSelect, onDelete }) {
  return (
    <div className="flex flex-col gap-1.5 p-2">
      {alerts.map(alert => {
        const severity = alert.alertData?.severity || 'medium'
        const isActive = alert.id === activeAlertId
        const cfg = STATUS_CONFIG[alert.status] || STATUS_CONFIG.queued
        const timeLabel = alert.completedAt
          ? formatRelativeTime(alert.completedAt)
          : formatRelativeTime(alert.createdAt)

        return (
          <div
            key={alert.id}
            className={`group rounded-xl border transition-colors ${
              isActive
                ? 'border-soc-accent bg-soc-accent/10 shadow-[inset_0_0_0_1px_rgba(56,139,253,0.12)]'
                : 'border-soc-border bg-soc-bg/50 hover:border-soc-accent/35 hover:bg-soc-surface'
            }`}
          >
            <div className="min-w-0 flex-1">
              <button
                onClick={() => onSelect(alert.id)}
                className="w-full min-w-0 px-3 py-2.5 text-left"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className={`h-2 w-2 rounded-full shrink-0 ${SEVERITY_DOT[severity] || 'bg-soc-muted'}`} />
                      <span className="truncate text-xs font-medium text-soc-text">{alert.name}</span>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-soc-muted">
                      <span className="rounded-full border border-soc-border/80 bg-soc-bg/70 px-1.5 py-0.5">
                        User: <span className="font-mono text-soc-text">{alert.alertData?.target_user || 'unknown'}</span>
                      </span>
                      <span className="rounded-full border border-soc-border/80 bg-soc-bg/70 px-1.5 py-0.5">
                        Host: <span className="font-mono text-soc-text">{alert.alertData?.target_host || 'unknown'}</span>
                      </span>
                    </div>
                  </div>

                  <div className={`flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] font-medium ${cfg.className}`}>
                    {cfg.icon}
                    {cfg.label}
                  </div>
                </div>

                <div className="mt-2 flex items-center justify-between gap-2 text-[11px] text-soc-muted">
                  <span className="truncate">
                    Source <span className="font-mono text-soc-text/80">{alert.alertData?.source_ip || 'unknown'}</span>
                  </span>
                  {timeLabel && (
                    <span className="shrink-0">{alert.completedAt ? `Updated ${timeLabel}` : `Started ${timeLabel}`}</span>
                  )}
                </div>
              </button>
            </div>

            {onDelete && (
              <div className="flex items-center pr-2 pb-2 pl-3">
                <button
                  onClick={e => { e.stopPropagation(); onDelete(alert.id) }}
                  className="flex items-center gap-1 rounded-lg border border-transparent px-1.5 py-1 text-[11px] text-soc-muted transition-colors hover:border-soc-critical/20 hover:bg-soc-critical/10 hover:text-soc-critical"
                  title="Remove from history"
                  aria-label={`Remove ${alert.name} from history`}
                >
                  <Trash2 size={12} />
                  Remove
                </button>
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}
