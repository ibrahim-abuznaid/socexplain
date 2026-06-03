import { useState, useCallback, useEffect, useRef } from 'react'
import Layout from './components/Layout.jsx'
import {
  fetchScenarios,
  fetchInvestigations,
  fetchInvestigation,
  deleteInvestigation,
  startInvestigation,
  startCustomInvestigation,
  startLiveInvestigation,
} from './api/sse.js'

// Default boots on whatever the user has working today. Switch to
// `anthropic:claude-sonnet-4-6` from the picker once ANTHROPIC_API_KEY is set.
const DEFAULT_MODEL = 'z-ai/glm-5'

export default function App() {
  const [scenarios, setScenarios] = useState([])
  const [scenariosLoading, setScenariosLoading] = useState(true)
  const [scenariosError, setScenariosError] = useState(null)

  // Alert queue: { id, invId, scenarioId, alertData, status, name, createdAt, completedAt }
  const [alertQueue, setAlertQueue] = useState([])
  const [activeAlertId, setActiveAlertId] = useState(null)

  // Per-alert investigation state: { steps, tier1, tier2, mitre, error }
  const [investigations, setInvestigations] = useState({})

  const [model, setModel] = useState(DEFAULT_MODEL)
  const [sidebarTab, setSidebarTab] = useState('scenarios')

  // Map of alertId → abort function for active SSE streams
  const stopFnsRef = useRef({})

  // ── Load history on mount ──────────────────────────────────────────────
  useEffect(() => {
    Promise.all([fetchScenarios(), fetchInvestigations()])
      .then(([scenarioList, history]) => {
        setScenarios(scenarioList)

        // Populate queue from DB history (most recent first, already sorted)
        const queueItems = history.map(inv => ({
          id: `hist-${inv.id}`,
          invId: inv.id,
          scenarioId: inv.scenario_id,
          alertData: inv.alert,
          status: inv.status,
          name: inv.alert?.type || 'Investigation',
          createdAt: inv.created_at,
          completedAt: inv.completed_at,
          model: inv.model,
        }))

        setAlertQueue(queueItems)

        // Load full investigation data for all completed items (steps+tiers already in inv)
        const invMap = {}
        history.forEach(inv => {
          const alertId = `hist-${inv.id}`
          invMap[alertId] = {
            steps: inv.steps || [],
            tier1: inv.tier1 || null,
            tier2: inv.tier2 || null,
            mitre: inv.mitre || null,
            stats: inv.usage || null,
            error: null,
          }
        })
        setInvestigations(invMap)

        // Auto-select the most recent one and pre-load its full data
        if (queueItems.length > 0) {
          const first = queueItems[0]
          setActiveAlertId(first.id)
          if (first.invId) {
            fetchInvestigation(first.invId).then(full => {
              setInvestigations(prev => ({
                ...prev,
                [first.id]: {
                  steps: full.steps || [],
                  tier1: full.tier1 || null,
                  tier2: full.tier2 || null,
                  mitre: full.mitre || null,
                  stats: full.usage || null,
                  error: null,
                },
              }))
            }).catch(() => {})
          }
        }
      })
      .catch(err => setScenariosError(err.message))
      .finally(() => setScenariosLoading(false))
  }, [])

  // ── Internal helpers ───────────────────────────────────────────────────

  // Fetch the full investigation (steps + tiers) from the DB when selecting a
  // history item. The list endpoint returns only summaries to stay lightweight.
  const _loadFullIfNeeded = useCallback((alertId, invId) => {
    if (!invId) return
    fetchInvestigation(invId).then(full => {
      setInvestigations(prev => {
        const cached = prev[alertId]
        if (cached?.tier1 || (cached?.steps?.length ?? 0) > 0) return prev
        return {
          ...prev,
          [alertId]: {
            steps: full.steps || [],
            tier1: full.tier1 || null,
            tier2: full.tier2 || null,
            mitre: full.mitre || null,
            stats: full.usage || null,
            error: null,
          },
        }
      })
    }).catch(() => {})
  }, [])

  const _updateAlertField = useCallback((alertId, fields) => {
    setAlertQueue(q => q.map(a => a.id === alertId ? { ...a, ...fields } : a))
  }, [])

  const _appendStep = useCallback((alertId, step) => {
    setInvestigations(prev => ({
      ...prev,
      [alertId]: {
        ...prev[alertId],
        steps: [...(prev[alertId]?.steps || []), step],
      },
    }))
  }, [])

  const _setTierData = useCallback((alertId, key, data) => {
    setInvestigations(prev => ({
      ...prev,
      [alertId]: { ...prev[alertId], [key]: data },
    }))
  }, [])

  // ── Run a new investigation ────────────────────────────────────────────
  // mode: 'scenario' | 'custom' | 'live'
  const _startStream = useCallback((alertId, scenarioId, alertData, mode) => {
    setInvestigations(prev => ({
      ...prev,
      [alertId]: { steps: [], tier1: null, tier2: null, mitre: null, stats: null, error: null },
    }))
    _updateAlertField(alertId, { status: 'investigating' })
    setActiveAlertId(alertId)

    const opts = {
      model,
      onEvent: (event) => {
        if (event.type === 'started') {
          _updateAlertField(alertId, { invId: event.data.investigation_id })
        } else if (event.type === 'thought') {
          _appendStep(alertId, event.data)
        } else if (event.type === 'tier1') {
          _setTierData(alertId, 'tier1', event.data)
        } else if (event.type === 'tier2') {
          _setTierData(alertId, 'tier2', event.data)
        } else if (event.type === 'mitre') {
          _setTierData(alertId, 'mitre', event.data)
        } else if (event.type === 'stats') {
          _setTierData(alertId, 'stats', event.data)
        } else if (event.type === 'stopped') {
          _updateAlertField(alertId, { status: 'stopped', completedAt: new Date().toISOString() })
          delete stopFnsRef.current[alertId]
        }
      },
      onError: (err) => {
        _updateAlertField(alertId, { status: 'error', completedAt: new Date().toISOString() })
        setInvestigations(prev => ({
          ...prev,
          [alertId]: { ...prev[alertId], error: err.message },
        }))
        delete stopFnsRef.current[alertId]
      },
      onDone: () => {
        _updateAlertField(alertId, { status: 'done', completedAt: new Date().toISOString() })
        delete stopFnsRef.current[alertId]
      },
    }

    let stop
    if (mode === 'live') {
      stop = startLiveInvestigation({ alert: alertData, ...opts })
    } else if (mode === 'custom') {
      stop = startCustomInvestigation({ alert: alertData, ...opts })
    } else {
      stop = startInvestigation({ scenarioId, ...opts })
    }

    stopFnsRef.current[alertId] = stop
  }, [model, _updateAlertField, _appendStep, _setTierData])

  // ── Handle scenario click ──────────────────────────────────────────────
  const handleScenarioSelect = useCallback((scenario) => {
    // Check if already in queue with a done result — show it, don't re-run
    const existing = alertQueue.find(
      a => a.scenarioId === scenario.id && (a.status === 'done' || a.status === 'investigating')
    )
    if (existing) {
      setActiveAlertId(existing.id)
      _loadFullIfNeeded(existing.id, existing.invId)
      return
    }

    const alertId = `alert-${Date.now()}`
    setAlertQueue(q => [{
      id: alertId,
      invId: null,
      scenarioId: scenario.id,
      alertData: scenario.alert,
      status: 'queued',
      name: scenario.name,
      createdAt: new Date().toISOString(),
      completedAt: null,
    }, ...q])

    _startStream(alertId, scenario.id, scenario.alert, 'scenario')
  }, [alertQueue, _startStream, _loadFullIfNeeded])

  // ── Handle custom paste alert ──────────────────────────────────────────
  const handleCustomAlert = useCallback((alert) => {
    const alertId = `custom-${Date.now()}`
    setAlertQueue(q => [{
      id: alertId,
      invId: null,
      scenarioId: alert.scenario_id || null,
      alertData: alert,
      status: 'queued',
      name: alert.type || 'Custom Alert',
      createdAt: new Date().toISOString(),
      completedAt: null,
    }, ...q])

    _startStream(alertId, alert.scenario_id, alert, 'custom')
  }, [_startStream])

  // ── Stop a running investigation ───────────────────────────────────────
  const handleStop = useCallback((alertId) => {
    const stopFn = stopFnsRef.current[alertId]
    if (stopFn) {
      stopFn()
      delete stopFnsRef.current[alertId]
    }
    _updateAlertField(alertId, { status: 'stopped', completedAt: new Date().toISOString() })
  }, [_updateAlertField])

  // ── Regenerate (force re-run regardless of cache) ──────────────────────
  const handleRegenerate = useCallback((alertId) => {
    const item = alertQueue.find(a => a.id === alertId)
    if (!item) return

    // Stop any existing stream
    const stopFn = stopFnsRef.current[alertId]
    if (stopFn) { stopFn(); delete stopFnsRef.current[alertId] }

    const mode = item.isLive ? 'live' : (item.scenarioId ? 'scenario' : 'custom')
    _startStream(alertId, item.scenarioId, item.alertData, mode)
  }, [alertQueue, _startStream])

  // ── Handle live Wazuh alert from LivePanel ─────────────────────────────
  const handleLiveAlert = useCallback((item) => {
    const { alert: alertData } = item
    const alertId = `live-${alertData.id || Date.now()}`

    // Don't re-add if already in queue
    const existing = alertQueue.find(a => a.id === alertId)
    if (existing) {
      setActiveAlertId(alertId)
      return
    }

    setAlertQueue(q => [{
      id: alertId,
      invId: null,
      scenarioId: alertData.scenario_id,
      alertData,
      status: 'queued',
      name: alertData.type || 'Live Alert',
      createdAt: alertData.timestamp || new Date().toISOString(),
      completedAt: null,
      isLive: true,
      wazuhMeta: item.wazuh_meta,
    }, ...q])

    _startStream(alertId, alertData.scenario_id, alertData, 'live')
    setSidebarTab('scenarios') // Switch to main view when investigation starts
  }, [alertQueue, _startStream])

  // ── Select from history queue (AlertQueue clicks) ─────────────────────
  const handleAlertSelect = useCallback((alertId) => {
    setActiveAlertId(alertId)
    const item = alertQueue.find(a => a.id === alertId)
    _loadFullIfNeeded(alertId, item?.invId)
  }, [alertQueue, _loadFullIfNeeded])

  // ── Delete from history ────────────────────────────────────────────────
  const handleDelete = useCallback(async (alertId) => {
    const item = alertQueue.find(a => a.id === alertId)
    if (!item) return

    // Stop if running
    const stopFn = stopFnsRef.current[alertId]
    if (stopFn) { stopFn(); delete stopFnsRef.current[alertId] }

    // Delete from backend DB if it has a backend ID
    if (item.invId) {
      try { await deleteInvestigation(item.invId) } catch (_) {}
    }

    setAlertQueue(q => q.filter(a => a.id !== alertId))
    setInvestigations(prev => {
      const next = { ...prev }
      delete next[alertId]
      return next
    })
    if (activeAlertId === alertId) {
      setActiveAlertId(null)
    }
  }, [alertQueue, activeAlertId])

  // ── Derived values ─────────────────────────────────────────────────────
  const activeInvestigation = activeAlertId ? investigations[activeAlertId] : null
  const activeAlert = activeAlertId ? alertQueue.find(a => a.id === activeAlertId) : null

  return (
    <Layout
      scenarios={scenarios}
      scenariosLoading={scenariosLoading}
      scenariosError={scenariosError}
      alertQueue={alertQueue}
      activeAlertId={activeAlertId}
      activeAlert={activeAlert}
      activeInvestigation={activeInvestigation}
      onScenarioSelect={handleScenarioSelect}
      onCustomAlert={handleCustomAlert}
      onAlertSelect={handleAlertSelect}
      onStop={handleStop}
      onRegenerate={handleRegenerate}
      onDelete={handleDelete}
      onLiveAlert={handleLiveAlert}
      model={model}
      onModelChange={setModel}
      sidebarTab={sidebarTab}
      onSidebarTabChange={setSidebarTab}
    />
  )
}
