import { useState, useEffect, useCallback } from 'react'
import {
  Shield,
  BookOpen,
  FileJson,
  Radio,
  Clock,
  Loader,
  ChevronDown,
  History,
  Sun,
  Moon,
  Wallet,
} from 'lucide-react'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

function SpendBadge() {
  const [data, setData] = useState(null)
  const refresh = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/spend`)
      if (res.ok) setData(await res.json())
    } catch (_) {}
  }, [])
  useEffect(() => {
    refresh()
    const id = setInterval(refresh, 15000) // refresh every 15s
    return () => clearInterval(id)
  }, [refresh])
  if (!data) return null
  const pct = Math.min(100, Math.round((data.total_usd / Math.max(0.0001, data.cap_usd)) * 100))
  const exhausted = data.exhausted
  const color = exhausted
    ? 'border-red-500/40 bg-red-500/10 text-red-400'
    : pct > 75
      ? 'border-amber-500/40 bg-amber-500/10 text-amber-400'
      : 'border-soc-low/30 bg-soc-low/10 text-soc-low'
  return (
    <button
      type="button"
      title={`Spend: $${data.total_usd.toFixed(4)} / $${data.cap_usd.toFixed(2)}  ·  Remaining $${data.remaining_usd.toFixed(4)}  ·  Click to reset`}
      onClick={async () => {
        if (!confirm(`Reset spend counter? Currently $${data.total_usd.toFixed(4)} of $${data.cap_usd.toFixed(2)} used.`)) return
        await fetch(`${API_BASE}/spend/reset`, { method: 'POST' })
        refresh()
      }}
      className={`hidden md:flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-mono ${color}`}
    >
      <Wallet size={11} />
      <span>${data.total_usd.toFixed(2)} / ${data.cap_usd.toFixed(0)}</span>
      <span className="opacity-60">({pct}%)</span>
    </button>
  )
}
import AlertQueue from './AlertQueue.jsx'
import ScenarioGrid from './ScenarioGrid.jsx'
import PasteAlert from './PasteAlert.jsx'
import InvestigationPanel from './InvestigationPanel.jsx'
import SkillsManager from './SkillsManager.jsx'
import LivePanel from './LivePanel.jsx'
import { useTheme } from '../useTheme.js'

const MODEL_PRESETS = [
  // Direct Anthropic API — billed to ANTHROPIC_API_KEY, capped at $5 by
  // the spend tracker on the backend. Works locally and on Render.
  'anthropic:claude-sonnet-4-6',
  'anthropic:claude-haiku-4-5',
  'anthropic:claude-opus-4-7',
  // OpenRouter-served models
  'z-ai/glm-5',
  'openai/gpt-4.1-mini',
  'anthropic/claude-sonnet-4-6',
  'google/gemini-2.5-flash',
]

const SIDEBAR_TABS = [
  {
    id: 'scenarios',
    label: 'Scenarios',
    fullLabel: 'Guided scenarios',
    hint: 'Pick a prepared case and learn the workflow.',
    icon: Shield,
  },
  {
    id: 'paste',
    label: 'Paste',
    fullLabel: 'Paste an alert',
    hint: 'Bring your own JSON alert and investigate it.',
    icon: FileJson,
  },
  {
    id: 'live',
    label: 'Live',
    fullLabel: 'Live alerts',
    hint: 'Watch incoming alerts and investigate them.',
    icon: Radio,
  },
  {
    id: 'skills',
    label: 'Skills',
    fullLabel: 'Skills & playbooks',
    hint: 'Review or edit the playbooks the agent follows.',
    icon: BookOpen,
  },
]

export default function Layout({
  scenarios, scenariosLoading, scenariosError,
  alertQueue, activeAlertId, activeAlert, activeInvestigation,
  onScenarioSelect, onCustomAlert, onAlertSelect,
  onStop, onRegenerate, onDelete,
  onLiveAlert,
  model, onModelChange,
  sidebarTab, onSidebarTabChange,
}) {
  const investigatedAlertIds = alertQueue.filter(a => a.isLive).map(a => a.id)
  const activeHistoryCount = alertQueue.filter(a => a.status === 'investigating').length
  const [historyOpen, setHistoryOpen] = useState(true)
  const [theme, toggleTheme] = useTheme()
  const isLight = theme === 'light'

  const activeTabMeta = SIDEBAR_TABS.find(t => t.id === sidebarTab) || SIDEBAR_TABS[0]

  return (
    <div className="flex min-h-screen flex-col bg-soc-bg text-soc-text lg:h-screen lg:overflow-hidden">
      <header className="shrink-0 border-b border-soc-border bg-soc-surface/95">
        <div className="flex items-center gap-3 px-3 py-1.5 md:px-4">
          <div className="flex min-w-0 items-center gap-2">
            <div className="rounded-lg border border-soc-accent/20 bg-soc-accent/10 p-1.5">
              <Shield className="text-soc-accent" size={14} />
            </div>
            <span className="whitespace-nowrap text-sm font-bold tracking-wide">
              SOC<span className="text-soc-accent">-Explain</span>
            </span>
            <span className="hidden truncate rounded-full border border-soc-border bg-soc-bg px-2 py-0.5 text-[10px] text-soc-muted 2xl:inline">
              Beginner-friendly AI triage workspace
            </span>
          </div>

          <div className="ml-auto flex shrink-0 items-center gap-1.5">
            <SpendBadge />
            <span className="hidden text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-muted lg:inline">
              Model
            </span>

            <div className="hidden items-center gap-1 lg:flex">
              {MODEL_PRESETS.map(preset => {
                const short = preset.split('/').pop()
                return (
                  <button
                    key={preset}
                    onClick={() => onModelChange(preset)}
                    title={preset}
                    className={`whitespace-nowrap rounded-full border px-2 py-0.5 text-[10px] transition-colors ${
                      model === preset
                        ? 'border-soc-accent bg-soc-accent/15 text-soc-accent'
                        : 'border-soc-border bg-soc-surface text-soc-muted hover:border-soc-accent/40 hover:text-soc-text'
                    }`}
                  >
                    {short}
                  </button>
                )
              })}
            </div>

            <input
              id="model-input"
              value={model}
              list="model-presets"
              onChange={e => onModelChange(e.target.value)}
              className="soc-input w-36 py-1 font-mono text-[11px] sm:w-44 lg:w-48"
              placeholder="Model name"
              aria-label="Model"
            />

            <button
              type="button"
              onClick={toggleTheme}
              title={isLight ? 'Switch to dark mode' : 'Switch to light mode'}
              aria-label={isLight ? 'Switch to dark mode' : 'Switch to light mode'}
              aria-pressed={isLight}
              className="flex shrink-0 items-center justify-center rounded-lg border border-soc-border bg-soc-bg/70 p-1.5 text-soc-muted transition-colors hover:border-soc-accent/40 hover:text-soc-text"
            >
              {isLight ? <Moon size={14} /> : <Sun size={14} />}
            </button>
          </div>
        </div>
      </header>

      <datalist id="model-presets">
        {MODEL_PRESETS.map(preset => (
          <option key={preset} value={preset} />
        ))}
      </datalist>

      <div className="flex flex-1 flex-col lg:min-h-0 lg:flex-row lg:overflow-hidden">
        <aside className="flex w-full shrink-0 flex-col border-b border-soc-border bg-soc-surface/60 lg:w-72 lg:border-b-0 lg:border-r xl:w-80">
          {/* Tab rail - sticky at top of sidebar */}
          <nav className="shrink-0 border-b border-soc-border/70 bg-soc-bg/40 p-1.5">
            <div className="grid grid-cols-4 gap-1">
              {SIDEBAR_TABS.map(tab => {
                const Icon = tab.icon
                const isActive = sidebarTab === tab.id

                return (
                  <button
                    key={tab.id}
                    onClick={() => onSidebarTabChange(tab.id)}
                    title={tab.hint}
                    className={`flex flex-col items-center gap-1 rounded-lg border px-1 py-2 transition-all ${
                      isActive
                        ? 'border-soc-accent bg-soc-accent/10 text-soc-accent'
                        : 'border-transparent text-soc-muted hover:border-soc-border hover:bg-soc-surface hover:text-soc-text'
                    }`}
                  >
                    <Icon size={15} />
                    <span className="text-[10px] font-medium leading-none">{tab.label}</span>
                  </button>
                )
              })}
            </div>
          </nav>

          {/* Active panel header - shows tab title and hint */}
          <div className="shrink-0 border-b border-soc-border/70 bg-soc-bg/20 px-3 py-2">
            <p className="text-xs font-semibold text-soc-text">{activeTabMeta.fullLabel}</p>
            <p className="mt-0.5 text-[11px] leading-relaxed text-soc-muted">{activeTabMeta.hint}</p>
          </div>

          {/* Single scrollable column: active panel + history */}
          <div className="flex min-h-0 flex-1 flex-col lg:overflow-y-auto">
            <div className="flex-1">
              {sidebarTab === 'scenarios' && (
                <ScenarioGrid
                  scenarios={scenarios}
                  loading={scenariosLoading}
                  error={scenariosError}
                  onSelect={onScenarioSelect}
                  alertQueue={alertQueue}
                />
              )}

              {sidebarTab === 'paste' && (
                <PasteAlert onSubmit={onCustomAlert} />
              )}

              {sidebarTab === 'live' && (
                <LivePanel onLiveAlert={onLiveAlert} investigatedAlertIds={investigatedAlertIds} />
              )}

              {sidebarTab === 'skills' && (
                <div className="space-y-2 p-2.5">
                  <div className="rounded-lg border border-soc-accent/20 bg-soc-accent/10 p-2.5">
                    <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-soc-accent">What skills do</p>
                    <p className="mt-1 text-xs leading-relaxed text-soc-text">
                      Skills tell the agent how to investigate specific alert patterns, what evidence to look for, and when to stop.
                    </p>
                  </div>
                  <div className="rounded-lg border border-soc-border bg-soc-bg/40 p-2.5 text-xs leading-relaxed text-soc-muted">
                    Open a playbook on the right to read it in plain language. Edit it only when the steps need to change. Create a new one when a recurring alert pattern needs its own playbook.
                  </div>
                </div>
              )}
            </div>

            {/* Recent investigations - collapsible footer */}
            <div className="shrink-0 border-t border-soc-border/70 bg-soc-bg/30">
              <button
                onClick={() => setHistoryOpen(o => !o)}
                className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors hover:bg-soc-surface/60"
                aria-expanded={historyOpen}
              >
                <div className="flex min-w-0 items-center gap-2">
                  <History size={13} className="shrink-0 text-soc-muted" />
                  <span className="text-xs font-semibold text-soc-text">Recent investigations</span>
                  <span className="rounded-full border border-soc-border bg-soc-bg px-1.5 py-0.5 text-[10px] text-soc-muted">
                    {alertQueue.length}
                  </span>
                </div>
                <div className="flex items-center gap-2 text-[10px] text-soc-muted">
                  {activeHistoryCount > 0 && (
                    <span className="flex items-center gap-1 text-soc-accent">
                      <Loader size={10} className="animate-spin" />
                      {activeHistoryCount}
                    </span>
                  )}
                  <ChevronDown size={14} className={`transition-transform ${historyOpen ? 'rotate-180' : ''}`} />
                </div>
              </button>

              {historyOpen && (
                <div className="border-t border-soc-border/60 bg-soc-bg/10">
                  {alertQueue.length > 0 ? (
                    <AlertQueue
                      alerts={alertQueue}
                      activeAlertId={activeAlertId}
                      onSelect={onAlertSelect}
                      onDelete={onDelete}
                    />
                  ) : (
                    <div className="flex flex-col items-center justify-center px-4 py-6 text-center">
                      <Clock size={16} className="text-soc-muted" />
                      <p className="mt-2 text-xs font-medium text-soc-text">No investigations yet</p>
                      <p className="mt-1 text-[11px] leading-relaxed text-soc-muted">
                        Start a scenario or paste an alert. Cases will appear here.
                      </p>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </aside>

        <main className="min-w-0 flex-1 overflow-visible p-2.5 lg:overflow-hidden lg:p-3 lg:pl-0">
          {sidebarTab === 'skills' ? (
            <div className="soc-card flex h-full flex-col overflow-hidden">
              <div className="border-b border-soc-border/80 px-4 py-3">
                <h1 className="text-base font-semibold text-soc-text">Skills and playbooks</h1>
                <p className="mt-1 text-xs text-soc-muted">
                  Review how the agent investigates alerts, or edit the playbook when the workflow needs to change.
                </p>
              </div>
              <div className="min-h-0 flex-1">
                <SkillsManager />
              </div>
            </div>
          ) : (
            <div className="h-full overflow-visible lg:overflow-hidden">
              <InvestigationPanel
                alert={activeAlert}
                investigation={activeInvestigation}
                onStop={onStop}
                onRegenerate={onRegenerate}
              />
            </div>
          )}
        </main>
      </div>
    </div>
  )
}
