import { useState, useEffect, useRef } from 'react'
import { ChevronDown, ChevronRight, Brain, Wrench, Eye, CheckCircle2, Activity, Clock } from 'lucide-react'

const STEP_CONFIG = {
  reasoning: {
    icon: Brain,
    label: 'Reasoning',
    className: 'thought-reasoning',
    iconColor: 'text-soc-accent',
  },
  tool_call: {
    icon: Wrench,
    label: 'Tool Call',
    className: 'thought-tool_call',
    iconColor: 'text-soc-high',
  },
  observation: {
    icon: Eye,
    label: 'Observation',
    className: 'thought-observation',
    iconColor: 'text-soc-low',
  },
  complete: {
    icon: CheckCircle2,
    label: 'Complete',
    className: 'thought-complete',
    iconColor: 'text-purple-400',
  },
  progress: {
    icon: Activity,
    label: 'Progress',
    className: 'thought-progress',
    iconColor: 'text-soc-muted',
  },
}

function ProgressBar({ value, max }) {
  const pct = Math.min(100, Math.round((value / max) * 100))
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1 rounded-full bg-soc-border overflow-hidden">
        <div
          className="h-full rounded-full bg-soc-accent/60 transition-all duration-300"
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="text-[10px] text-soc-muted tabular-nums">{pct}%</span>
    </div>
  )
}

function ProgressStep({ step }) {
  const m = step.metadata || {}

  if (m.event === 'compaction') {
    return (
      <div className="flex items-center gap-2 px-3 py-1.5 bg-soc-surface/40 rounded text-[10px] text-soc-muted border border-soc-border/50">
        <Activity size={10} className="shrink-0 text-yellow-500/70" />
        <span>Context compacted ({m.messages_before} → {m.messages_after} messages)</span>
      </div>
    )
  }

  return (
    <div className="px-3 py-2 bg-soc-surface/40 rounded border border-soc-border/50 space-y-1.5">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-[10px] text-soc-muted">
          <Activity size={10} className="shrink-0 text-soc-accent/60" />
          <span>Iteration {m.iteration ?? '?'} / {m.max_iterations ?? '?'}</span>
          {m.tool_calls_so_far > 0 && (
            <span className="text-soc-muted/70">· {m.tool_calls_so_far} tool calls</span>
          )}
          {m.prompt_tokens > 0 && (
            <span className="text-soc-muted/70">· ~{(m.prompt_tokens + (m.completion_tokens || 0)).toLocaleString()} tokens</span>
          )}
        </div>
      </div>
      {m.max_iterations && (
        <ProgressBar value={m.iteration ?? 0} max={m.max_iterations} />
      )}
    </div>
  )
}

function ThoughtStepCard({ step, isLast, isStreaming }) {
  if (step.type === 'progress') {
    return <ProgressStep step={step} />
  }

  const config = STEP_CONFIG[step.type] || STEP_CONFIG.reasoning
  const Icon = config.icon
  const m = step.metadata || {}

  return (
    <div className={`fade-slide-in rounded p-3 ${config.className}`}>
      <div className="flex items-center gap-2 mb-1.5 flex-wrap">
        <Icon size={13} className={`shrink-0 ${config.iconColor}`} />
        <span className={`text-xs font-semibold ${config.iconColor}`}>{config.label}</span>
        {step.tool_name && (
          <span className="text-xs font-mono bg-soc-border px-1.5 py-0.5 rounded text-soc-muted">
            {step.tool_name}
          </span>
        )}
        {m.elapsed_ms !== undefined && (
          <span className="ml-auto flex items-center gap-1 text-[10px] text-soc-muted/70">
            <Clock size={9} />
            {m.elapsed_ms}ms
          </span>
        )}
        {m.truncated && (
          <span className="text-[10px] text-yellow-500/70 bg-yellow-500/10 px-1.5 py-0.5 rounded">truncated</span>
        )}
        {m.error && (
          <span className="text-[10px] text-red-400 bg-red-500/10 px-1.5 py-0.5 rounded">error</span>
        )}
      </div>
      <pre
        className={`text-xs text-soc-text/90 whitespace-pre-wrap font-mono leading-relaxed ${
          isLast && isStreaming ? 'cursor-blink' : ''
        }`}
      >
        {step.type === 'observation'
          ? _prettyObs(step.content)
          : step.content}
      </pre>

      {/* Final step stats */}
      {step.type === 'complete' && m.total_iterations && (
        <div className="mt-2 pt-2 border-t border-soc-border/50 flex gap-4 text-[10px] text-soc-muted">
          <span>{m.total_iterations} iterations</span>
          <span>{m.total_tool_calls} tool calls</span>
          {m.total > 0 && <span>~{m.total.toLocaleString()} tokens used</span>}
        </div>
      )}
    </div>
  )
}

/** Try to pretty-print JSON observations; fall back to raw text. */
function _prettyObs(content) {
  try {
    const obj = JSON.parse(content)
    return JSON.stringify(obj, null, 2)
  } catch {
    return content
  }
}

export default function ReasoningPanel({ steps = [], isStreaming = false, defaultOpen = false }) {
  const [expanded, setExpanded] = useState(defaultOpen)
  const bottomRef = useRef(null)

  // Auto-expand when investigation starts (first step arrives)
  useEffect(() => {
    if (steps.length === 1) setExpanded(true)
  }, [steps.length])

  // Expand when investigation completes (if caller requests it)
  useEffect(() => {
    if (defaultOpen) setExpanded(true)
  }, [defaultOpen])

  // Auto-scroll to bottom while streaming
  useEffect(() => {
    if (expanded && isStreaming && bottomRef.current) {
      bottomRef.current.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    }
  }, [steps, expanded, isStreaming])

  const nonProgress = steps.filter(s => s.type !== 'complete' && s.type !== 'progress')
  const toolCalls = steps.filter(s => s.type === 'tool_call').length

  // Latest progress step for the status bar
  const latestProgress = [...steps].reverse().find(s => s.type === 'progress' && s.metadata?.iteration)

  return (
    <div className="overflow-hidden rounded-2xl border border-soc-border bg-soc-bg/40">
      <button
        onClick={() => setExpanded(e => !e)}
        className="flex w-full items-center justify-between px-4 py-3 transition-colors hover:bg-soc-surface"
      >
        <div className="flex items-center gap-3 min-w-0">
          <Brain size={15} className="text-soc-accent shrink-0" />
          <div className="min-w-0">
            <div className="text-sm font-medium text-soc-text">How the agent reasoned</div>
            <div className="text-[11px] text-soc-muted">Detailed analyst view with tool calls and observations.</div>
          </div>
          {isStreaming && (
            <span className="flex items-center gap-1 text-xs text-soc-accent">
              <span className="w-1.5 h-1.5 rounded-full bg-soc-accent animate-pulse" />
              Live
            </span>
          )}
          {isStreaming && latestProgress?.metadata && (
            <span className="text-xs text-soc-muted">
              iter {latestProgress.metadata.iteration}/{latestProgress.metadata.max_iterations}
              {latestProgress.metadata.tool_calls_so_far > 0 && ` · ${latestProgress.metadata.tool_calls_so_far} calls`}
            </span>
          )}
          {!isStreaming && steps.length > 0 && (
            <span className="text-xs text-soc-muted">{nonProgress.length} steps · {toolCalls} tool calls</span>
          )}
        </div>
        {expanded
          ? <ChevronDown size={15} className="text-soc-muted shrink-0" />
          : <ChevronRight size={15} className="text-soc-muted shrink-0" />
        }
      </button>

      {/* Steps */}
      {expanded && (
        <div className="flex max-h-96 flex-col gap-2 overflow-y-auto border-t border-soc-border/80 bg-soc-bg/60 p-3">
          {steps.length === 0 ? (
            <div className="text-xs text-soc-muted text-center py-4">Waiting for agent…</div>
          ) : (
            <>
              {steps.map((step, i) => (
                <ThoughtStepCard
                  key={i}
                  step={step}
                  isLast={i === steps.length - 1}
                  isStreaming={isStreaming}
                />
              ))}
              <div ref={bottomRef} />
            </>
          )}
        </div>
      )}
    </div>
  )
}
