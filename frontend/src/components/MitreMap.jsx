import { ExternalLink } from 'lucide-react'

function ConfidenceBar({ value }) {
  const pct = Math.round(value * 100)
  const color =
    pct >= 90 ? 'bg-soc-critical' :
    pct >= 70 ? 'bg-soc-high' :
    pct >= 50 ? 'bg-soc-accent' :
    'bg-soc-low'

  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 bg-soc-border rounded-full h-1.5">
        <div
          className={`h-1.5 rounded-full transition-all ${color}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="text-xs font-mono text-soc-muted w-8 text-right">{pct}%</span>
    </div>
  )
}

function TechniqueRow({ entry }) {
  const mitreUrl = `https://attack.mitre.org/techniques/${entry.technique_id.replace('.', '/')}/`

  return (
    <div className="border border-soc-border rounded-lg p-4 bg-soc-bg hover:border-soc-accent/30 transition-colors">
      <div className="flex items-start justify-between gap-4 mb-3">
        <div className="flex items-center gap-3">
          <a
            href={mitreUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-1 font-mono text-sm font-bold text-soc-accent hover:underline"
          >
            {entry.technique_id}
            <ExternalLink size={11} className="opacity-60" />
          </a>
          <span className="text-sm text-soc-text font-medium">{entry.technique_name}</span>
        </div>
      </div>

      <p className="text-xs text-soc-muted leading-relaxed mb-3">{entry.rationale}</p>

      <div className="flex items-center gap-3">
        <span className="text-xs text-soc-muted">Confidence</span>
        <div className="flex-1">
          <ConfidenceBar value={entry.confidence} />
        </div>
      </div>
    </div>
  )
}

export default function MitreMap({ mitre }) {
  if (!mitre) {
    return (
      <div className="flex items-center justify-center h-40 text-soc-muted text-sm">
        MITRE ATT&CK mapping will appear here once the investigation completes.
      </div>
    )
  }

  return (
    <div className="max-w-3xl flex flex-col gap-5">
      {/* Summary card */}
      <div className="border border-soc-border rounded-xl p-4 bg-soc-surface">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-soc-text">Attack Summary</h3>
          <div className="flex items-center gap-2">
            <span className="text-xs text-soc-muted">Overall confidence</span>
            <span className="font-mono text-sm font-bold text-soc-accent">
              {Math.round(mitre.overall_confidence * 100)}%
            </span>
          </div>
        </div>
        <p className="text-sm text-soc-muted leading-relaxed">{mitre.attack_summary}</p>
        <div className="mt-3">
          <ConfidenceBar value={mitre.overall_confidence} />
        </div>
      </div>

      {/* Technique table */}
      <div>
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-soc-text">Detected Techniques</h3>
          <span className="text-xs text-soc-muted">{mitre.techniques.length} techniques</span>
        </div>
        <div className="flex flex-col gap-3">
          {mitre.techniques.map(entry => (
            <TechniqueRow key={entry.technique_id} entry={entry} />
          ))}
        </div>
      </div>
    </div>
  )
}
