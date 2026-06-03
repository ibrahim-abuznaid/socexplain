import { useState, useEffect } from 'react'
import {
  Shield,
  AlertTriangle,
  Loader,
  Square,
  RefreshCw,
  Radio,
  ChevronDown,
  ChevronRight,
  CheckCircle,
  Clock,
  Copy,
  Check,
  FileSearch,
  Globe2,
} from 'lucide-react'
import ReasoningPanel from './ReasoningPanel.jsx'
import TierVerdict from './TierVerdict.jsx'
import TierNarrative from './TierNarrative.jsx'
import MitreMap from './MitreMap.jsx'
import OnlineSearchPanel from './OnlineSearchPanel.jsx'

const SEVERITY_BADGE = {
  critical: 'severity-critical',
  high:     'severity-high',
  medium:   'severity-medium',
  low:      'severity-low',
}

const OUTPUT_TABS = [
  { id: 'verdict', label: 'Verdict first', subtitle: 'Start here' },
  { id: 'narrative', label: 'Investigation story', subtitle: 'Evidence walkthrough' },
  { id: 'mitre', label: 'MITRE map', subtitle: 'Technique mapping' },
  { id: 'osint', label: 'Online OSINT', subtitle: 'Pivots & web search' },
]

function tier2ToMarkdown(tier2) {
  if (!tier2?.steps?.length) return ''
  return tier2.steps
    .map(s => (
      `### Step ${s.step_number} — ${s.timestamp || ''}\n` +
      `**What happened:** ${s.what_happened}\n\n` +
      `**Evidence:** ${s.evidence}\n\n` +
      `**Why it matters:** ${s.why_it_matters}\n`
    ))
    .join('\n')
}

function buildInvestigationMarkdown(alert, investigation) {
  if (!alert || !investigation) return ''
  const a = alert.alertData || {}
  const t1 = investigation.tier1
  const t2 = investigation.tier2
  const m = investigation.mitre
  const lines = []

  lines.push(`# SOC-Explain Investigation`)
  lines.push('')
  lines.push(`**Alert:** ${a.type || alert.name || ''}`)
  lines.push(`**Severity:** ${(a.severity || 'unknown').toUpperCase()}`)
  lines.push(`**Source IP:** \`${a.source_ip || 'n/a'}\``)
  lines.push(`**Target user:** \`${a.target_user || 'n/a'}\``)
  lines.push(`**Target host:** \`${a.target_host || 'n/a'}\``)
  lines.push(`**Detected at:** ${a.timestamp || 'n/a'}`)
  if (alert.invId) lines.push(`**Investigation ID:** ${alert.invId}`)
  lines.push('')

  if (t1) {
    lines.push(`## Tier 1 — Verdict (${t1.severity})`)
    lines.push(t1.summary || '')
    lines.push('')
    if (t1.recommended_action) {
      lines.push(`**Recommended action:** ${t1.recommended_action}`)
      lines.push('')
    }
  }

  if (t2?.steps?.length) {
    lines.push(`## Tier 2 — Investigation narrative`)
    lines.push(tier2ToMarkdown(t2))
  }

  if (m?.techniques?.length) {
    lines.push(`## MITRE ATT&CK map`)
    if (m.attack_summary) {
      lines.push(m.attack_summary)
      lines.push('')
    }
    for (const t of m.techniques) {
      lines.push(`- **${t.technique_id} — ${t.technique_name}** (confidence ${Math.round((t.confidence || 0) * 100)}%)`)
      lines.push(`  ${t.rationale}`)
    }
    if (typeof m.overall_confidence === 'number') {
      lines.push('')
      lines.push(`_Overall confidence: ${Math.round(m.overall_confidence * 100)}%_`)
    }
  }

  return lines.join('\n')
}

function EmptyState() {
  return (
    <div className="soc-card flex h-full flex-col items-center justify-center gap-4 p-6 text-center">
      <div className="flex h-12 w-12 items-center justify-center rounded-full bg-soc-accent/10">
        <Shield size={24} className="text-soc-accent" />
      </div>
      <div>
        <h2 className="mb-2 text-lg font-semibold text-soc-text">Choose how you want to start</h2>
        <p className="mx-auto max-w-xl text-xs leading-relaxed text-soc-muted">
          Pick a guided scenario, paste a JSON alert, or open live mode. When a case starts, the verdict will appear here first and the deeper evidence will stay available below it.
        </p>
      </div>

      <div className="grid max-w-3xl gap-2 text-left md:grid-cols-3">
        <div className="rounded-xl border border-soc-accent/20 bg-soc-accent/10 p-3">
          <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-soc-accent">1. Start</p>
          <p className="mt-1.5 text-xs leading-relaxed text-soc-text">Choose a scenario or alert from the workspace.</p>
        </div>
        <div className="rounded-xl border border-soc-high/20 bg-soc-high/10 p-3">
          <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-soc-high">2. Verdict</p>
          <p className="mt-1.5 text-xs leading-relaxed text-soc-text">Start with the concise outcome.</p>
        </div>
        <div className="rounded-xl border border-soc-low/20 bg-soc-low/10 p-3">
          <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-soc-low">3. Evidence</p>
          <p className="mt-1.5 text-xs leading-relaxed text-soc-text">Open details only when needed.</p>
        </div>
      </div>
    </div>
  )
}

function formatDisplayValue(value) {
  return value || 'Unknown'
}

function formatDisplayTime(value) {
  if (!value) return 'Unknown'
  try {
    return new Date(value).toLocaleString()
  } catch {
    return value
  }
}

function CollapsibleSection({ title, description, meta, open, onToggle, children }) {
  return (
    <section className="soc-card overflow-hidden">
      <button
        onClick={onToggle}
        className="flex w-full items-start justify-between gap-3 px-3 py-3 text-left transition-colors hover:bg-soc-surface/80"
      >
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-soc-text">{title}</span>
            {meta && <span className="text-[10px] text-soc-muted">{meta}</span>}
          </div>
          <p className="mt-1 text-[11px] leading-relaxed text-soc-muted">{description}</p>
        </div>
        <div className="mt-0.5 shrink-0 text-soc-muted">
          {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
        </div>
      </button>
      {open && <div className="border-t border-soc-border/80 p-3">{children}</div>}
    </section>
  )
}

export default function InvestigationPanel({ alert, investigation, onStop, onRegenerate }) {
  const [activeTab, setActiveTab] = useState('verdict')
  const [showReasoning, setShowReasoning] = useState(false)
  const [copyState, setCopyState] = useState({ alert: false, report: false })

  useEffect(() => {
    setActiveTab('verdict')
    setShowReasoning(false)
    setCopyState({ alert: false, report: false })
  }, [alert?.id])

  async function copyAlertJson() {
    if (!alert?.alertData) return
    try {
      await navigator.clipboard.writeText(JSON.stringify(alert.alertData, null, 2))
      setCopyState(s => ({ ...s, alert: true }))
      setTimeout(() => setCopyState(s => ({ ...s, alert: false })), 1500)
    } catch (_) {}
  }

  async function copyReportMarkdown() {
    const md = buildInvestigationMarkdown(alert, investigation)
    if (!md) return
    try {
      await navigator.clipboard.writeText(md)
      setCopyState(s => ({ ...s, report: true }))
      setTimeout(() => setCopyState(s => ({ ...s, report: false })), 1500)
    } catch (_) {}
  }

  if (!alert || !investigation) return <EmptyState />

  const alertData = alert.alertData
  const isInvestigating = alert.status === 'investigating'
  const isDone = alert.status === 'done'
  const isStopped = alert.status === 'stopped'
  const hasError = alert.status === 'error'
  const isLive = alert.isLive === true

  const steps = investigation.steps || []
  const tiersReady = investigation.tier1 || investigation.tier2 || investigation.mitre
  const readyCount = [investigation.tier1, investigation.tier2, investigation.mitre].filter(Boolean).length
  const stats = investigation.stats
  const totalTokens = stats?.total_tokens || (stats?.prompt_tokens || 0) + (stats?.completion_tokens || 0)
  const costUsd = stats?.estimated_cost_usd
  const costLabel = typeof costUsd === 'number'
    ? (costUsd < 0.01 ? `<$0.01` : `$${costUsd.toFixed(4)}`)
    : null
  const caseSummary = isInvestigating
    ? 'The agent is collecting evidence. Start with the verdict as soon as it appears.'
    : isDone
      ? 'The case is ready. Read the verdict first, then open the story or advanced evidence if you need more context.'
      : isStopped
        ? 'This case was stopped before completion. Partial results may still help you understand what happened.'
        : hasError
          ? 'The investigation ran into an error. You can review the partial evidence or run it again.'
          : 'Open the results below to understand what happened.'
  const nextStep = isInvestigating
    ? 'Wait for the verdict card to populate, then read it before opening the advanced evidence sections.'
    : isDone
      ? 'Use the Verdict first tab to get the shortest explanation, then move to Investigation story if you want the step-by-step breakdown.'
      : isStopped
        ? 'Review the evidence already collected, then re-run the investigation if you need a complete answer.'
        : 'Open the results tabs below to continue.'

  return (
    <div className="soc-card flex h-full flex-col overflow-hidden">
      <div className="shrink-0 border-b border-soc-border/80 bg-soc-surface px-4 py-3">
        <div className="flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`rounded-full px-2 py-0.5 text-[10px] font-semibold capitalize ${SEVERITY_BADGE[alertData?.severity] || ''}`}>
                {(alertData?.severity || 'unknown').toUpperCase()}
              </span>
              {isLive && (
                <span className="flex items-center gap-1 rounded-full border border-soc-accent/20 bg-soc-accent/10 px-2 py-0.5 text-[10px] font-semibold text-soc-accent">
                  <Radio size={9} className={isInvestigating ? 'animate-pulse' : ''} />
                  LIVE
                </span>
              )}
              {isDone && (
                <span className="flex items-center gap-1 rounded-full border border-soc-low/20 bg-soc-low/10 px-2 py-0.5 text-[10px] font-semibold text-soc-low">
                  <CheckCircle size={10} />
                  Complete
                </span>
              )}
              {isInvestigating && (
                <span className="flex items-center gap-1 rounded-full border border-soc-accent/20 bg-soc-accent/10 px-2 py-0.5 text-[10px] font-semibold text-soc-accent">
                  <Loader size={10} className="animate-spin" />
                  Investigating
                </span>
              )}
              {isStopped && (
                <span className="rounded-full border border-soc-border bg-soc-border/50 px-2 py-0.5 text-[10px] font-semibold text-soc-muted">
                  Stopped
                </span>
              )}
              {hasError && (
                <span className="rounded-full border border-soc-critical/20 bg-soc-critical/10 px-2 py-0.5 text-[10px] font-semibold text-soc-critical">
                  Error
                </span>
              )}
              {totalTokens > 0 && (
                <span
                  title={`Tokens: ${totalTokens.toLocaleString()}${costLabel ? ` · Estimated cost: ${costLabel}` : ''}`}
                  className="rounded-full border border-soc-border bg-soc-bg/60 px-2 py-0.5 text-[10px] font-mono text-soc-muted"
                >
                  {totalTokens.toLocaleString()} tok{costLabel ? ` · ${costLabel}` : ''}
                </span>
              )}
            </div>
            <h1 className="mt-2 text-lg font-semibold text-soc-text md:text-xl">{alertData?.type || alert.name}</h1>
            <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-soc-muted md:text-sm">{caseSummary}</p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <button
              onClick={copyAlertJson}
              title="Copy the alert as JSON"
              className="flex items-center gap-1.5 rounded-lg border border-soc-border bg-soc-surface px-2.5 py-1.5 text-xs text-soc-muted transition-colors hover:border-soc-accent/40 hover:text-soc-text"
            >
              {copyState.alert ? <Check size={12} className="text-soc-low" /> : <Copy size={12} />}
              {copyState.alert ? 'Copied' : 'Copy alert JSON'}
            </button>
            {(isDone || isStopped) && (
              <button
                onClick={copyReportMarkdown}
                title="Copy the full report as Markdown"
                className="flex items-center gap-1.5 rounded-lg border border-soc-border bg-soc-surface px-2.5 py-1.5 text-xs text-soc-muted transition-colors hover:border-soc-accent/40 hover:text-soc-text"
              >
                {copyState.report ? <Check size={12} className="text-soc-low" /> : <Copy size={12} />}
                {copyState.report ? 'Copied' : 'Copy report'}
              </button>
            )}
            {isInvestigating && (
              <button
                onClick={() => onStop(alert.id)}
                className="flex items-center gap-1.5 rounded-lg border border-soc-critical/30 bg-soc-critical/15 px-2.5 py-1.5 text-xs text-soc-critical transition-colors hover:bg-soc-critical/25"
              >
                <Square size={12} fill="currentColor" />
                Stop investigation
              </button>
            )}

            {(isDone || isStopped || hasError) && (
              <button
                onClick={() => onRegenerate(alert.id)}
                className="flex items-center gap-1.5 rounded-lg border border-soc-high/30 bg-soc-high/15 px-2.5 py-1.5 text-xs text-soc-high transition-colors hover:bg-soc-high/25"
              >
                <RefreshCw size={13} />
                Run again
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-3">
        <div className="flex flex-col gap-3">
          <div className="grid gap-3 xl:grid-cols-[minmax(0,1.7fr)_minmax(240px,0.9fr)]">
            <section className="soc-card-muted p-3">
              <div className="flex items-center gap-2">
                <FileSearch size={14} className="text-soc-accent" />
                <h2 className="text-xs font-semibold uppercase tracking-[0.12em] text-soc-text">Case overview</h2>
              </div>
              <div className="mt-3 grid gap-2 sm:grid-cols-2">
                <div className="rounded-lg border border-soc-border/80 bg-soc-bg/60 p-2.5">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">User</p>
                  <p className="mt-1.5 font-mono text-xs text-soc-text">{formatDisplayValue(alertData?.target_user)}</p>
                </div>
                <div className="rounded-lg border border-soc-border/80 bg-soc-bg/60 p-2.5">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">Host</p>
                  <p className="mt-1.5 font-mono text-xs text-soc-text">{formatDisplayValue(alertData?.target_host)}</p>
                </div>
                <div className="rounded-lg border border-soc-border/80 bg-soc-bg/60 p-2.5">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">Source IP</p>
                  <p className="mt-1.5 font-mono text-xs text-soc-text">{formatDisplayValue(alertData?.source_ip)}</p>
                </div>
                <div className="rounded-lg border border-soc-border/80 bg-soc-bg/60 p-2.5">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">Detected at</p>
                  <p className="mt-1.5 text-xs text-soc-text">{formatDisplayTime(alertData?.timestamp)}</p>
                </div>
              </div>
              {alert.invId && (
                <div className="mt-2 rounded-lg border border-soc-border/70 bg-soc-bg/40 p-2.5">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">Investigation ID</p>
                  <p className="mt-1.5 break-all font-mono text-[11px] text-soc-text/80">{alert.invId}</p>
                </div>
              )}
            </section>

            <section className="soc-card-muted p-3">
              <div className="flex items-center gap-2">
                <CheckCircle size={14} className="text-soc-low" />
                <h2 className="text-xs font-semibold uppercase tracking-[0.12em] text-soc-text">Recommended next step</h2>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-soc-text">{nextStep}</p>
              <div className="mt-3 grid gap-2 sm:grid-cols-3 xl:grid-cols-1">
                <div className="rounded-lg border border-soc-border/80 bg-soc-bg/60 p-2.5">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">Progress</p>
                  <p className="mt-1.5 text-xs text-soc-text">{readyCount}/3 views</p>
                </div>
                <div className="rounded-lg border border-soc-border/80 bg-soc-bg/60 p-2.5">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">Evidence</p>
                  <p className="mt-1.5 text-xs text-soc-text">{steps.length} updates</p>
                </div>
                <div className="rounded-lg border border-soc-border/80 bg-soc-bg/60 p-2.5">
                  <p className="flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted">
                    <Clock size={11} />
                    Status
                  </p>
                  <p className="mt-1.5 text-xs text-soc-text">
                    {isInvestigating ? 'In progress' : isDone ? 'Ready to review' : isStopped ? 'Stopped early' : hasError ? 'Needs rerun' : 'Waiting'}
                  </p>
                </div>
              </div>
            </section>
          </div>

          <section className="soc-card overflow-hidden">
            <div className="border-b border-soc-border/80 px-4 py-3">
              <h2 className="text-base font-semibold text-soc-text">Case results</h2>
              <p className="mt-1 text-xs leading-relaxed text-soc-muted">
                Start with the verdict for the shortest answer. The investigation story and MITRE map add more detail when you need it.
              </p>
            </div>

            <div className="flex flex-wrap gap-1.5 border-b border-soc-border/80 px-3 py-2.5">
              {OUTPUT_TABS.map(tab => {
                const hasData = tab.id === 'verdict'
                  ? !!investigation.tier1
                  : tab.id === 'narrative'
                    ? !!investigation.tier2
                    : tab.id === 'mitre'
                      ? !!investigation.mitre
                      : true // OSINT tab is always usable

                const Icon = tab.id === 'osint' ? Globe2 : null

                return (
                  <button
                    key={tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    className={`min-w-[9.5rem] rounded-xl border px-3 py-2 text-left transition-colors ${
                      activeTab === tab.id
                        ? 'border-soc-accent bg-soc-accent/10 text-soc-accent'
                        : 'border-soc-border bg-soc-bg/50 text-soc-muted hover:border-soc-accent/30 hover:text-soc-text'
                    }`}
                  >
                    <div className="flex items-center gap-2 text-xs font-medium">
                      {Icon && <Icon size={12} />}
                      <span>{tab.label}</span>
                      {!hasData && tab.id !== 'osint' && isInvestigating && (
                        <Loader size={12} className="animate-spin opacity-60" />
                      )}
                    </div>
                    <div className="mt-0.5 text-[11px] opacity-80">{tab.subtitle}</div>
                  </button>
                )
              })}
            </div>

            <div className="px-4 py-4">
              {activeTab === 'osint' ? (
                <OnlineSearchPanel key={alert.id} alertData={alertData} />
              ) : tiersReady ? (
                <>
                  {activeTab === 'verdict' && <TierVerdict tier1={investigation.tier1} />}
                  {activeTab === 'narrative' && <TierNarrative tier2={investigation.tier2} />}
                  {activeTab === 'mitre' && <MitreMap mitre={investigation.mitre} />}
                </>
              ) : isInvestigating && steps.length > 0 ? (
                <div>
                  <div className="mb-2 flex items-center gap-2">
                    <Loader size={14} className="text-soc-accent animate-spin" />
                    <span className="text-sm font-semibold text-soc-text">Agent is investigating — live reasoning</span>
                  </div>
                  <p className="mb-3 text-xs leading-relaxed text-soc-muted">
                    Watch it reason, call tools, and read the evidence in real time. The verdict, story, and MITRE map appear here the moment they're ready.
                  </p>
                  <ReasoningPanel steps={steps} isStreaming={true} defaultOpen={true} />
                </div>
              ) : (
                <div className="rounded-xl border border-soc-border bg-soc-bg/50 p-5 text-center">
                  <Loader size={18} className="mx-auto mb-2 text-soc-accent animate-spin" />
                  <p className="text-sm font-medium text-soc-text">
                    {isInvestigating ? 'Starting the investigation…' : 'Results are not ready yet'}
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-soc-muted">
                    {isInvestigating
                      ? 'The agent is spinning up — live reasoning will appear here in a moment.'
                      : 'If this case was stopped or failed, you can review the advanced evidence below or run the investigation again.'}
                  </p>
                </div>
              )}
            </div>
          </section>

          {hasError && investigation.error && (
            <div className="flex items-start gap-2 rounded-xl border border-soc-critical/20 bg-soc-critical/10 p-3 text-soc-critical">
              <AlertTriangle size={16} className="shrink-0 mt-0.5" />
              <div>
                <div className="mb-1 text-sm font-medium">Investigation failed</div>
                <div className="text-xs font-mono text-soc-critical/70">{investigation.error}</div>
              </div>
            </div>
          )}

          {isStopped && (
            <div className="flex items-center gap-2 rounded-xl border border-soc-border bg-soc-border/40 p-2.5 text-soc-muted">
              <Square size={13} className="text-soc-muted" fill="currentColor" />
              <span className="text-xs">Investigation stopped. Partial results may be below. Click <strong className="text-soc-high">Run again</strong> to start over.</span>
            </div>
          )}

          {steps.length > 0 && !isInvestigating && (
            <CollapsibleSection
              title="Advanced evidence: agent reasoning"
              description="Open the internal reasoning trace and tool calls only when you want the detailed analyst view."
              meta={`${steps.length} updates`}
              open={showReasoning}
              onToggle={() => setShowReasoning(open => !open)}
            >
              <ReasoningPanel
                steps={steps}
                isStreaming={false}
                defaultOpen={showReasoning}
              />
            </CollapsibleSection>
          )}
        </div>
      </div>
    </div>
  )
}
