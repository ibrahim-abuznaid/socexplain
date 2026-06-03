import { PlayCircle, AlertTriangle, Loader, CheckCircle, ChevronRight } from 'lucide-react'

const SEVERITY_STYLE = {
  critical: 'severity-critical',
  high: 'severity-high',
  medium: 'severity-medium',
  low: 'severity-low',
}

const SCENARIO_ICONS = {
  '01_password_spray': '🔑',
  '02_lateral_movement': '↔️',
  '03_data_exfiltration': '📤',
  '04_privilege_escalation': '⬆️',
  '05_phishing_malware': '🎣',
}

export default function ScenarioGrid({ scenarios, loading, error, onSelect, alertQueue = [] }) {
  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center gap-3 py-16 text-soc-muted">
        <Loader size={24} className="animate-spin" />
        <span className="text-sm">Loading scenarios…</span>
      </div>
    )
  }

  if (error) {
    return (
      <div className="p-4">
        <div className="flex items-start gap-2 text-soc-critical bg-soc-critical/10 border border-soc-critical/20 rounded p-3">
          <AlertTriangle size={16} className="shrink-0 mt-0.5" />
          <div>
            <div className="text-sm font-medium">Failed to load scenarios</div>
            <div className="text-xs mt-1 text-soc-muted">{error}</div>
            <div className="text-xs mt-1 text-soc-muted">Is the backend running at localhost:8000?</div>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-2 p-2.5">
      {scenarios.map(scenario => {
        const existing = alertQueue.find(a => a.scenarioId === scenario.id)
        const isDone = existing?.status === 'done'
        const isRunning = existing?.status === 'investigating'
        const buttonLabel = isDone ? 'Open previous results' : isRunning ? 'Open running investigation' : 'Start guided investigation'
        const helperLabel = isDone
          ? 'You already have saved results for this scenario.'
          : isRunning
            ? 'This scenario is currently running. Open it to follow along.'
            : 'Best for learning the flow with prepared evidence.'

        return (
          <button
            key={scenario.id}
            onClick={() => onSelect(scenario)}
            className="group w-full rounded-xl border border-soc-border bg-soc-bg/70 p-3 text-left transition-all hover:border-soc-accent/45 hover:bg-soc-surface"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-base">{SCENARIO_ICONS[scenario.id] || '🔍'}</span>
                  <span className="text-sm font-semibold leading-tight text-soc-text group-hover:text-soc-accent">
                    {scenario.name}
                  </span>
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-soc-muted">{helperLabel}</p>
              </div>
              <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
                {isDone && (
                  <span className="flex items-center gap-1 rounded-full border border-soc-low/30 bg-soc-low/10 px-1.5 py-0.5 text-[10px] font-medium text-soc-low">
                    <CheckCircle size={10} />
                    Ready
                  </span>
                )}
                {isRunning && (
                  <span className="flex items-center gap-1 rounded-full border border-soc-accent/30 bg-soc-accent/10 px-1.5 py-0.5 text-[10px] font-medium text-soc-accent">
                    <Loader size={10} className="animate-spin" />
                    Running
                  </span>
                )}
                <span className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold capitalize ${SEVERITY_STYLE[scenario.severity]}`}>
                  {scenario.severity}
                </span>
              </div>
            </div>

            <p className="mt-2 line-clamp-2 text-xs leading-relaxed text-soc-text/90">{scenario.description}</p>

            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              <span className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">ATT&CK</span>
              {scenario.mitre_techniques.slice(0, 2).map(t => (
                <span key={t} className="rounded-full border border-soc-border bg-soc-border/50 px-1.5 py-0.5 font-mono text-[10px] text-soc-muted">
                  {t}
                </span>
              ))}
              {scenario.mitre_techniques.length > 2 && (
                <span className="text-[10px] text-soc-muted">+{scenario.mitre_techniques.length - 2}</span>
              )}
            </div>

            <div className="mt-2.5 flex items-center justify-between gap-2 rounded-lg border border-soc-border/80 bg-soc-surface/60 px-2.5 py-2">
              <div className="min-w-0">
                <p className="text-xs font-medium text-soc-text">{buttonLabel}</p>
                <p className="mt-0.5 hidden text-[11px] text-soc-muted xl:block">
                  {isDone ? 'Open the saved case without rerunning it.' : 'The case will open in the workspace on the right.'}
                </p>
              </div>
              <span className="flex shrink-0 items-center gap-1 rounded-full bg-soc-accent/15 px-2 py-1 text-[11px] font-medium text-soc-accent">
                {isDone ? <CheckCircle size={11} /> : <PlayCircle size={11} />}
                Go
                <ChevronRight size={11} />
              </span>
            </div>
          </button>
        )
      })}
    </div>
  )
}
