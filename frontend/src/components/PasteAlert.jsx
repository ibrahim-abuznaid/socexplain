import { useState } from 'react'
import { Send, AlertCircle, FileJson, CheckCircle } from 'lucide-react'

const EXAMPLE_ALERT = {
  type: 'Multiple Failed Logins Detected',
  severity: 'critical',
  source_ip: '185.220.101.47',
  target_user: 'j.morrison',
  target_host: 'CORP-DC01',
  timestamp: '2025-03-15T02:17:43Z',
  scenario_id: '01_password_spray',
}

export default function PasteAlert({ onSubmit }) {
  const [json, setJson] = useState('')
  const [error, setError] = useState(null)

  function handleSubmit() {
    setError(null)
    let parsed
    try {
      parsed = JSON.parse(json.trim())
    } catch {
      setError('Invalid JSON. Please check your alert format.')
      return
    }

    const required = ['type', 'severity', 'source_ip', 'target_user', 'target_host', 'timestamp']
    const missing = required.filter(k => !parsed[k])
    if (missing.length) {
      setError(`Missing required fields: ${missing.join(', ')}`)
      return
    }

    const validSeverities = ['critical', 'high', 'medium', 'low']
    if (!validSeverities.includes(parsed.severity?.toLowerCase())) {
      setError(`severity must be one of: ${validSeverities.join(', ')}`)
      return
    }

    onSubmit({ ...parsed, severity: parsed.severity.toLowerCase() })
    setJson('')
  }

  function loadExample() {
    setJson(JSON.stringify(EXAMPLE_ALERT, null, 2))
    setError(null)
  }

  return (
    <div className="flex flex-col gap-2.5 p-2.5">
      <div className="rounded-lg border border-soc-border bg-soc-bg/40 p-2.5">
        <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">Required fields</p>
        <p className="mt-1 text-[11px] leading-relaxed text-soc-muted">
          <code className="rounded bg-soc-border px-1 text-soc-text">type</code>,{' '}
          <code className="rounded bg-soc-border px-1 text-soc-text">severity</code>,{' '}
          <code className="rounded bg-soc-border px-1 text-soc-text">source_ip</code>,{' '}
          <code className="rounded bg-soc-border px-1 text-soc-text">target_user</code>,{' '}
          <code className="rounded bg-soc-border px-1 text-soc-text">target_host</code>,{' '}
          <code className="rounded bg-soc-border px-1 text-soc-text">timestamp</code>
        </p>
      </div>

      <div className="flex items-center justify-end">
        <button
          onClick={loadExample}
          className="flex items-center gap-1 text-xs text-soc-accent hover:underline"
        >
          <FileJson size={11} />
          Load example
        </button>
      </div>

      <textarea
        value={json}
        onChange={e => { setJson(e.target.value); setError(null) }}
        placeholder={`{\n  "type": "...",\n  "severity": "critical",\n  "source_ip": "...",\n  "target_user": "...",\n  "target_host": "...",\n  "timestamp": "...",\n  "scenario_id": "01_password_spray"\n}`}
        className="soc-input h-52 resize-none font-mono text-xs leading-relaxed placeholder:text-soc-muted/40"
        spellCheck={false}
      />

      {error && (
        <div className="flex items-start gap-2 rounded-xl border border-soc-critical/20 bg-soc-critical/10 p-3 text-soc-critical">
          <AlertCircle size={14} className="shrink-0 mt-0.5" />
          <span className="text-xs">{error}</span>
        </div>
      )}

      <button
        onClick={handleSubmit}
        disabled={!json.trim()}
        className="flex items-center justify-center gap-2 rounded-lg bg-soc-accent py-2 text-sm font-medium text-white transition-colors hover:bg-soc-accent/80 disabled:cursor-not-allowed disabled:opacity-40"
      >
        <Send size={14} />
        Investigate
      </button>

      <div className="rounded-xl border border-soc-border bg-soc-surface/50 p-2.5">
        <div className="flex items-start gap-2">
          <CheckCircle size={14} className="mt-0.5 shrink-0 text-soc-low" />
          <div className="text-xs leading-relaxed text-soc-muted">
            <span className="font-medium text-soc-text">Tip:</span> Include <code className="rounded bg-soc-border px-1">scenario_id</code> to reuse pre-built log data, for example <code className="rounded bg-soc-border px-1">"01_password_spray"</code>.
          </div>
        </div>
      </div>
    </div>
  )
}
