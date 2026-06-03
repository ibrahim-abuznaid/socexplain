import { ShieldAlert, ShieldCheck, ShieldQuestion, Zap } from 'lucide-react'

const SEVERITY_CONFIG = {
  Critical: {
    className: 'severity-critical',
    icon: ShieldAlert,
    bg: 'bg-soc-critical/5 border-soc-critical/20',
  },
  High: {
    className: 'severity-high',
    icon: ShieldAlert,
    bg: 'bg-soc-high/5 border-soc-high/20',
  },
  Medium: {
    className: 'severity-medium',
    icon: ShieldQuestion,
    bg: 'bg-soc-medium/5 border-soc-medium/20',
  },
  Low: {
    className: 'severity-low',
    icon: ShieldCheck,
    bg: 'bg-soc-low/5 border-soc-low/20',
  },
}

export default function TierVerdict({ tier1 }) {
  if (!tier1) {
    return (
      <div className="flex items-center justify-center h-40 text-soc-muted text-sm">
        Verdict will appear here once the investigation completes.
      </div>
    )
  }

  const config = SEVERITY_CONFIG[tier1.severity] || SEVERITY_CONFIG.Medium
  const Icon = config.icon

  return (
    <div className="flex flex-col gap-5 max-w-3xl">
      {/* Severity badge */}
      <div className="flex items-center gap-4">
        <span className={`flex items-center gap-2 text-lg font-bold px-4 py-2 rounded-lg ${config.className}`}>
          <Icon size={20} />
          {tier1.severity.toUpperCase()}
        </span>
        <span className="text-soc-muted text-sm">Verdict for management</span>
      </div>

      {/* Summary */}
      <div className={`border rounded-xl p-5 ${config.bg}`}>
        <h3 className="text-xs font-semibold text-soc-muted uppercase tracking-wider mb-3">What happened</h3>
        <p className="text-soc-text leading-relaxed text-base">{tier1.summary}</p>
      </div>

      {/* Recommended action */}
      <div className="border border-soc-border rounded-xl p-5 bg-soc-surface">
        <div className="flex items-center gap-2 mb-3">
          <Zap size={15} className="text-soc-accent" />
          <h3 className="text-xs font-semibold text-soc-muted uppercase tracking-wider">Recommended Action</h3>
        </div>
        <p className="text-soc-text leading-relaxed">{tier1.recommended_action}</p>
      </div>
    </div>
  )
}
