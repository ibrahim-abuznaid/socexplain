import { Clock, FileSearch, Lightbulb } from 'lucide-react'

function formatTimestamp(ts) {
  if (!ts) return ''
  try {
    return new Date(ts).toLocaleString('en-US', {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hour12: false,
      timeZoneName: 'short',
    })
  } catch {
    return ts
  }
}

function NarrativeStep({ step }) {
  return (
    <div className="fade-slide-in flex gap-4">
      {/* Step number + connector line */}
      <div className="flex flex-col items-center">
        <div className="w-8 h-8 rounded-full bg-soc-accent/20 border border-soc-accent/40 flex items-center justify-center shrink-0">
          <span className="text-xs font-bold text-soc-accent">{step.step_number}</span>
        </div>
        <div className="w-px flex-1 bg-soc-border mt-2" />
      </div>

      {/* Step content */}
      <div className="flex-1 pb-6">
        {/* Timestamp */}
        {step.timestamp && (
          <div className="flex items-center gap-1.5 text-xs text-soc-muted mb-2">
            <Clock size={11} />
            <span className="font-mono">{formatTimestamp(step.timestamp)}</span>
          </div>
        )}

        {/* What happened */}
        <h4 className="text-soc-text font-semibold text-sm mb-3 leading-snug">{step.what_happened}</h4>

        {/* Evidence */}
        <div className="bg-soc-bg border border-soc-border rounded-lg p-3 mb-3">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-soc-muted mb-2">
            <FileSearch size={11} />
            <span>Evidence</span>
          </div>
          <p className="text-xs font-mono text-soc-text/80 leading-relaxed whitespace-pre-wrap">{step.evidence}</p>
        </div>

        {/* Why it matters */}
        <div className="bg-soc-high/5 border border-soc-high/20 rounded-lg p-3">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-soc-high mb-2">
            <Lightbulb size={11} />
            <span>Why this matters</span>
          </div>
          <p className="text-xs text-soc-text/80 leading-relaxed">{step.why_it_matters}</p>
        </div>
      </div>
    </div>
  )
}

export default function TierNarrative({ tier2 }) {
  if (!tier2) {
    return (
      <div className="flex items-center justify-center h-40 text-soc-muted text-sm">
        Investigation narrative will appear here once the investigation completes.
      </div>
    )
  }

  return (
    <div className="max-w-3xl">
      <div className="flex items-center gap-2 mb-6">
        <h3 className="text-sm font-semibold text-soc-text">Attack Timeline</h3>
        <span className="text-xs text-soc-muted">{tier2.steps.length} steps reconstructed</span>
      </div>
      <div className="flex flex-col">
        {tier2.steps.map(step => (
          <NarrativeStep key={step.step_number} step={step} />
        ))}
      </div>
    </div>
  )
}
