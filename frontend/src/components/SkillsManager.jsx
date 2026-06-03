import { useState, useEffect, useCallback } from 'react'
import { BookOpen, Plus, Trash2, Save, RotateCcw, ChevronRight, ChevronDown, Shield, Zap, Target, AlertTriangle, CheckCircle2, X } from 'lucide-react'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

// ---------------------------------------------------------------------------
// API helpers (local to this component to keep sse.js clean)
// ---------------------------------------------------------------------------

async function apiFetchSkills() {
  const res = await fetch(`${API_BASE}/skills`)
  if (!res.ok) throw new Error(`Failed to fetch skills: ${res.status}`)
  return (await res.json()).skills
}

async function apiFetchSkill(sourceFile) {
  const res = await fetch(`${API_BASE}/skills/${encodeURIComponent(sourceFile)}`)
  if (!res.ok) throw new Error(`Skill not found: ${res.status}`)
  return res.json()
}

async function apiSaveSkill(sourceFile, yamlText) {
  const res = await fetch(`${API_BASE}/skills/${encodeURIComponent(sourceFile)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ yaml_text: yamlText }),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail || 'Save failed')
  }
  return res.json()
}

async function apiCreateSkill(sourceFile, yamlText) {
  const res = await fetch(`${API_BASE}/skills`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source_file: sourceFile, yaml_text: yamlText }),
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail || 'Create failed')
  }
  return res.json()
}

async function apiDeleteSkill(sourceFile) {
  const res = await fetch(`${API_BASE}/skills/${encodeURIComponent(sourceFile)}`, {
    method: 'DELETE',
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail || 'Delete failed')
  }
  return res.json()
}

// ---------------------------------------------------------------------------
// New skill template
// ---------------------------------------------------------------------------

const NEW_SKILL_TEMPLATE = `name: My Custom Skill
description: >
  Describe what this skill investigates.
version: 1

match:
  alert_types:
    - "keyword one"
    - "keyword two"
  severity_min: medium

playbook:
  objective: >
    What should the agent determine by the end of this investigation?

  key_steps:
    - "First tool call to make"
    - "Second tool call to make"
    - "Third tool call to make"

  indicators_to_check:
    - "What to look for in the data"
    - "Anomaly patterns that indicate compromise"

  expected_mitre:
    - "T1000 - Technique Name"

  stop_conditions:
    - "When to stop and write the summary"
`

// ---------------------------------------------------------------------------
// Severity badge
// ---------------------------------------------------------------------------

function SeverityBadge({ severity }) {
  const colours = {
    low: 'text-soc-low bg-soc-low/10',
    medium: 'text-soc-medium bg-soc-medium/10',
    high: 'text-soc-high bg-soc-high/10',
    critical: 'text-soc-critical bg-soc-critical/10',
  }
  return (
    <span className={`text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded ${colours[severity] || colours.low}`}>
      {severity}+
    </span>
  )
}

// ---------------------------------------------------------------------------
// Skill list card (sidebar)
// ---------------------------------------------------------------------------

function SkillCard({ skill, isSelected, onSelect }) {
  return (
    <button
      onClick={() => onSelect(skill)}
      className={`w-full text-left px-3 py-3 border-b border-soc-border transition-colors ${
        isSelected
          ? 'bg-soc-accent/10 border-l-2 border-l-soc-accent'
          : 'hover:bg-soc-border/30'
      }`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex-1 min-w-0">
          <p className="text-xs font-medium text-soc-text truncate">{skill.name}</p>
          <p className="text-[10px] text-soc-muted mt-0.5 truncate">{skill.source_file}</p>
        </div>
        <SeverityBadge severity={skill.severity_min} />
      </div>
      {skill.match_keywords?.length > 0 && (
        <div className="flex flex-wrap gap-1 mt-1.5">
          {skill.match_keywords.slice(0, 3).map(kw => (
            <span key={kw} className="text-[9px] bg-soc-border text-soc-muted px-1.5 py-0.5 rounded">
              {kw}
            </span>
          ))}
          {skill.match_keywords.length > 3 && (
            <span className="text-[9px] text-soc-muted">+{skill.match_keywords.length - 3}</span>
          )}
        </div>
      )}
    </button>
  )
}

// ---------------------------------------------------------------------------
// Playbook structured view (read-only summary)
// ---------------------------------------------------------------------------

function PlaybookView({ detail }) {
  const [showRaw, setShowRaw] = useState(false)
  const pb = detail.playbook || {}

  const Section = ({ icon: Icon, title, items, color = 'text-soc-muted' }) => {
    const [open, setOpen] = useState(true)
    if (!items?.length) return null
    return (
      <div className="mb-3">
        <button onClick={() => setOpen(o => !o)} className="flex items-center gap-1.5 mb-1.5 w-full text-left">
          {open ? <ChevronDown size={11} className="text-soc-muted" /> : <ChevronRight size={11} className="text-soc-muted" />}
          <Icon size={11} className={color} />
          <span className={`text-[10px] font-semibold uppercase tracking-wider ${color}`}>{title}</span>
        </button>
        {open && (
          <ol className="space-y-1 ml-4">
            {items.map((item, i) => (
              <li key={i} className="flex gap-2 text-xs text-soc-text/80">
                <span className="text-soc-muted shrink-0 tabular-nums">{i + 1}.</span>
                <span>{item}</span>
              </li>
            ))}
          </ol>
        )}
      </div>
    )
  }

  return (
    <div className="space-y-3">
      {/* Objective */}
      {pb.objective && (
        <div className="bg-soc-accent/5 border border-soc-accent/20 rounded-lg px-4 py-3">
          <p className="text-[10px] font-semibold text-soc-accent uppercase tracking-wider mb-1">Objective</p>
          <p className="text-xs text-soc-text/90 leading-relaxed">{pb.objective}</p>
        </div>
      )}

      <Section icon={Zap} title="Investigation Steps" items={pb.key_steps} color="text-soc-accent" />
      <Section icon={Target} title="Indicators to Check" items={pb.indicators_to_check} color="text-soc-high" />
      <Section icon={Shield} title="Expected MITRE Techniques" items={pb.expected_mitre} color="text-purple-400" />
      <Section icon={CheckCircle2} title="Stop Conditions" items={pb.stop_conditions} color="text-soc-low" />

      {/* Raw YAML toggle */}
      <div className="border-t border-soc-border pt-3">
        <button
          onClick={() => setShowRaw(r => !r)}
          className="text-[10px] text-soc-muted hover:text-soc-text transition-colors"
        >
          {showRaw ? 'Hide' : 'Show'} raw YAML
        </button>
        {showRaw && (
          <pre className="mt-2 text-[10px] font-mono text-soc-text/70 bg-soc-bg rounded p-3 overflow-x-auto whitespace-pre border border-soc-border">
            {detail.raw_yaml}
          </pre>
        )}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// YAML editor panel
// ---------------------------------------------------------------------------

function YamlEditor({ initialYaml, onSave, onCancel, isSaving, saveError }) {
  const [yaml, setYaml] = useState(initialYaml)
  const isDirty = yaml !== initialYaml

  return (
    <div className="flex flex-col h-full gap-3">
      <div className="flex items-center justify-between">
        <p className="text-xs text-soc-muted">Edit the YAML directly. Changes are validated on save.</p>
        <div className="flex gap-2">
          <button
            onClick={onCancel}
            className="flex items-center gap-1.5 text-xs text-soc-muted hover:text-soc-text px-3 py-1.5 rounded border border-soc-border transition-colors"
          >
            <X size={11} /> Cancel
          </button>
          <button
            onClick={() => onSave(yaml)}
            disabled={isSaving || !isDirty}
            className={`flex items-center gap-1.5 text-xs px-3 py-1.5 rounded transition-colors ${
              isSaving || !isDirty
                ? 'bg-soc-border text-soc-muted cursor-not-allowed'
                : 'bg-soc-accent text-white hover:bg-soc-accent/80'
            }`}
          >
            <Save size={11} /> {isSaving ? 'Saving…' : 'Save'}
          </button>
        </div>
      </div>

      {saveError && (
        <div className="flex items-start gap-2 bg-soc-critical/10 border border-soc-critical/30 rounded px-3 py-2">
          <AlertTriangle size={12} className="text-soc-critical shrink-0 mt-0.5" />
          <p className="text-xs text-soc-critical">{saveError}</p>
        </div>
      )}

      <textarea
        value={yaml}
        onChange={e => setYaml(e.target.value)}
        className="flex-1 font-mono text-xs bg-soc-bg border border-soc-border rounded p-3 text-soc-text resize-none focus:outline-none focus:border-soc-accent leading-relaxed"
        spellCheck={false}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// New skill form
// ---------------------------------------------------------------------------

function NewSkillForm({ onCreated, onCancel }) {
  const [fileName, setFileName] = useState('')
  const [yaml, setYaml] = useState(NEW_SKILL_TEMPLATE)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState(null)

  const handleCreate = async () => {
    if (!fileName.trim()) { setError('File name is required'); return }
    setSaving(true)
    setError(null)
    try {
      await apiCreateSkill(fileName.trim(), yaml)
      onCreated()
    } catch (e) {
      setError(e.message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="flex flex-col gap-3 h-full">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-soc-text">New Skill</h3>
        <button onClick={onCancel} className="text-soc-muted hover:text-soc-text transition-colors"><X size={15} /></button>
      </div>

      <div>
        <label className="text-[10px] font-semibold text-soc-muted uppercase tracking-wider">File name</label>
        <div className="flex items-center mt-1 border border-soc-border rounded overflow-hidden">
          <input
            value={fileName}
            onChange={e => setFileName(e.target.value)}
            placeholder="my_skill"
            className="flex-1 bg-soc-bg text-soc-text text-xs px-3 py-1.5 font-mono focus:outline-none"
          />
          <span className="text-soc-muted text-xs pr-3">.yaml</span>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2 bg-soc-critical/10 border border-soc-critical/30 rounded px-3 py-2">
          <AlertTriangle size={12} className="text-soc-critical shrink-0 mt-0.5" />
          <p className="text-xs text-soc-critical">{error}</p>
        </div>
      )}

      <textarea
        value={yaml}
        onChange={e => setYaml(e.target.value)}
        className="flex-1 font-mono text-xs bg-soc-bg border border-soc-border rounded p-3 text-soc-text resize-none focus:outline-none focus:border-soc-accent leading-relaxed"
        spellCheck={false}
      />

      <div className="flex gap-2 justify-end">
        <button onClick={onCancel} className="text-xs text-soc-muted hover:text-soc-text px-3 py-1.5 rounded border border-soc-border transition-colors">
          Cancel
        </button>
        <button
          onClick={handleCreate}
          disabled={saving}
          className="flex items-center gap-1.5 text-xs bg-soc-accent text-white hover:bg-soc-accent/80 px-3 py-1.5 rounded transition-colors disabled:opacity-50"
        >
          <Plus size={11} /> {saving ? 'Creating…' : 'Create Skill'}
        </button>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Main SkillsManager component
// ---------------------------------------------------------------------------

export default function SkillsManager() {
  const [skills, setSkills] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  // Selected skill detail
  const [selectedFile, setSelectedFile] = useState(null)
  const [detail, setDetail] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)

  // Edit state
  const [editing, setEditing] = useState(false)
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState(null)

  // New skill mode
  const [creating, setCreating] = useState(false)

  // Delete confirm
  const [confirmDelete, setConfirmDelete] = useState(false)

  const loadSkills = useCallback(async () => {
    try {
      const list = await apiFetchSkills()
      setSkills(list)
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { loadSkills() }, [loadSkills])

  const handleSelectSkill = useCallback(async (skill) => {
    setSelectedFile(skill.source_file)
    setDetail(null)
    setEditing(false)
    setConfirmDelete(false)
    setSaveError(null)
    setDetailLoading(true)
    try {
      const d = await apiFetchSkill(skill.source_file)
      setDetail(d)
    } catch (e) {
      setError(e.message)
    } finally {
      setDetailLoading(false)
    }
  }, [])

  const handleSave = useCallback(async (yamlText) => {
    if (!selectedFile) return
    setSaving(true)
    setSaveError(null)
    try {
      await apiSaveSkill(selectedFile, yamlText)
      // Refresh both list and detail
      await loadSkills()
      const d = await apiFetchSkill(selectedFile)
      setDetail(d)
      setEditing(false)
    } catch (e) {
      setSaveError(e.message)
    } finally {
      setSaving(false)
    }
  }, [selectedFile, loadSkills])

  const handleDelete = useCallback(async () => {
    if (!selectedFile) return
    try {
      await apiDeleteSkill(selectedFile)
      setSelectedFile(null)
      setDetail(null)
      setEditing(false)
      setConfirmDelete(false)
      await loadSkills()
    } catch (e) {
      setError(e.message)
    }
  }, [selectedFile, loadSkills])

  const handleCreated = useCallback(async () => {
    setCreating(false)
    await loadSkills()
  }, [loadSkills])

  if (creating) {
    return (
      <div className="flex flex-col h-full p-4">
        <NewSkillForm
          onCreated={handleCreated}
          onCancel={() => setCreating(false)}
        />
      </div>
    )
  }

  return (
    <div className="flex h-full">
      {/* Left: skill list */}
      <div className="w-64 shrink-0 flex flex-col border-r border-soc-border">
        <div className="flex items-center justify-between px-3 py-2.5 border-b border-soc-border">
          <div className="flex items-center gap-2">
            <BookOpen size={13} className="text-soc-accent" />
            <span className="text-xs font-semibold text-soc-text">Playbooks</span>
            <span className="text-[10px] bg-soc-border text-soc-muted px-1.5 py-0.5 rounded-full">{skills.length}</span>
          </div>
          <button
            onClick={() => setCreating(true)}
            className="flex items-center gap-1 text-[10px] text-soc-accent hover:text-soc-accent/80 transition-colors"
            title="New skill"
          >
            <Plus size={12} /> New
          </button>
        </div>

        <div className="flex-1 overflow-y-auto">
          {loading && (
            <div className="text-xs text-soc-muted text-center py-8">Loading skills…</div>
          )}
          {error && (
            <div className="text-xs text-soc-critical px-3 py-4">{error}</div>
          )}
          {!loading && skills.length === 0 && (
            <div className="text-xs text-soc-muted text-center py-8">No skills loaded.</div>
          )}
          {skills.map(skill => (
            <SkillCard
              key={skill.source_file}
              skill={skill}
              isSelected={selectedFile === skill.source_file}
              onSelect={handleSelectSkill}
            />
          ))}
        </div>
      </div>

      {/* Right: detail / editor */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {!selectedFile && (
          <div className="flex-1 flex flex-col items-center justify-center text-center p-8">
            <BookOpen size={32} className="text-soc-border mb-3" />
            <p className="text-sm text-soc-muted">Select a skill to view its playbook</p>
            <p className="text-xs text-soc-muted/60 mt-1">or create a new one with the + button</p>
          </div>
        )}

        {detailLoading && (
          <div className="flex-1 flex items-center justify-center text-xs text-soc-muted">
            Loading…
          </div>
        )}

        {detail && !detailLoading && (
          <div className="flex flex-col h-full">
            {/* Skill header */}
            <div className="flex items-start justify-between px-5 py-3 border-b border-soc-border shrink-0">
              <div className="flex-1 min-w-0">
                <h2 className="text-sm font-bold text-soc-text truncate">{detail.name}</h2>
                <p className="text-[10px] text-soc-muted mt-0.5">{detail.source_file} · v{detail.version}</p>
              </div>

              <div className="flex items-center gap-2 ml-3">
                {/* Matched keywords pill list */}
                {detail.match?.alert_types?.slice(0, 2).map(kw => (
                  <span key={kw} className="text-[9px] bg-soc-border text-soc-muted px-1.5 py-0.5 rounded hidden xl:block">{kw}</span>
                ))}
                <SeverityBadge severity={detail.match?.severity_min} />

                {!editing && (
                  <>
                    <button
                      onClick={() => { setEditing(true); setSaveError(null) }}
                      className="text-xs text-soc-accent hover:text-soc-accent/80 border border-soc-accent/40 hover:border-soc-accent px-2.5 py-1 rounded transition-colors"
                    >
                      Edit
                    </button>
                    {confirmDelete ? (
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs text-soc-critical">Delete?</span>
                        <button onClick={handleDelete} className="text-xs bg-soc-critical text-white px-2 py-1 rounded hover:bg-soc-critical/80 transition-colors">Yes</button>
                        <button onClick={() => setConfirmDelete(false)} className="text-xs text-soc-muted hover:text-soc-text px-2 py-1 rounded border border-soc-border transition-colors">No</button>
                      </div>
                    ) : (
                      <button
                        onClick={() => setConfirmDelete(true)}
                        className="text-soc-muted hover:text-soc-critical transition-colors"
                        title="Delete skill"
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>

            {/* Content */}
            <div className="flex-1 overflow-y-auto p-5">
              {editing ? (
                <div className="h-full" style={{ minHeight: '400px' }}>
                  <YamlEditor
                    initialYaml={detail.raw_yaml}
                    onSave={handleSave}
                    onCancel={() => { setEditing(false); setSaveError(null) }}
                    isSaving={saving}
                    saveError={saveError}
                  />
                </div>
              ) : (
                <PlaybookView detail={detail} />
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
