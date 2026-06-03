# SOC-Explain — Project Context for Cursor

## What we are building

SOC-Explain is an AI-powered Security Operations Center (SOC) alert triage
assistant. It receives a security alert, autonomously investigates it like a
senior analyst would, and produces a tiered explanation designed to teach
junior analysts while giving managers and engineers exactly what they need.

The core innovation is the explainability layer — every finding comes with a
"why this matters" rationale written in plain language. No existing tool does
this. Existing tools give verdicts. We give lessons.

---

## The problem we are solving

SOC analysts receive thousands of alerts per day and ignore 62% of them due
to volume. The AI tools that flag these alerts behave like black boxes — they
say "threat detected" and stop. Junior analysts are left to figure out the
investigation themselves with no guidance. SOC-Explain fixes this by making
the investigation transparent, educational, and tiered for different audiences.

---

## How the system works

A security alert enters the system. The alert is a small JSON object — it
contains the alert type, severity, source IP, target user, target host, and
timestamp. This is exactly the format a real SIEM like Splunk or Microsoft
Sentinel would send via webhook.

The alert is passed to an AI agent. The agent runs a ReAct loop — it reasons
about what it needs to know, calls a tool to get that information, observes
the result, then decides what to do next. It loops until it has enough
evidence to write a complete investigation. The agent's thought steps are
streamed to the frontend in real time via SSE so the user can watch it reason.

Once the investigation is complete, the explainability engine takes the
agent's findings and generates three structured outputs — the three tiers.

---

## The three output tiers

**Tier 1 — Verdict (for managers)**
A 3-sentence plain English summary of what happened. Includes a severity
label (Critical / High / Medium / Low) and a single recommended action.
Short, decisive, no jargon.

**Tier 2 — Investigation Narrative (for junior analysts)**
A full step-by-step reconstruction of the attack. Each step has a timestamp,
what happened, the supporting evidence, and a "Why this matters" callout that
explains the attacker's reasoning and why this step is significant. This is
the teaching layer — it reads like a senior analyst explaining an
investigation to someone learning the job.

**MITRE ATT&CK Map (for security engineers)**
Every finding tagged to a specific MITRE ATT&CK technique code (e.g.
T1110.003 — Password Spray) with a human-readable rationale explaining
exactly why this finding maps to that technique. Includes a confidence score
for the overall investigation.

---

## The agent tools

The agent has 5 tools. Each tool queries the simulated log store and returns
realistic structured data.

**query_auth_logs** — returns login events filtered by username, source IP,
time window, and event type (success/failure/all). Used to detect brute
force, password spray, and account takeover.

**query_network_logs** — returns network connections filtered by source IP,
destination IP, port, and time window. Includes bytes transferred, protocol,
and connection frequency. Used to detect lateral movement, C2 beaconing, and
data exfiltration.

**query_endpoint_logs** — returns process creation, file writes, and registry
changes filtered by hostname, username, process name, and time window.
Includes parent-child process tree and command line arguments. Used to detect
malware execution and privilege escalation.

**check_threat_intel** — takes an indicator (IP address, domain, or file
hash) and returns its known malicious status, threat actor associations,
MITRE technique tags, and confidence score. Simulated from a static threat
intelligence database.

**get_user_context** — takes a username and returns their department, role,
typical working hours, normal login locations, admin privilege level, and
recent access changes. Used to detect anomalous behavior and assess blast
radius.

---

## The data layer

All log data is fully simulated — there is no real SIEM, no external
security APIs, and no live network connections. The simulated log store
contains structured JSON data representing realistic attack scenarios. The
agent queries this data through the 5 tool functions.

We have 5 pre-built attack scenarios. The system is designed so new scenarios
can be added later without changing any code.

**Scenario 1 — Password Spray → Account Takeover**
An attacker from a known malicious IP performs a password spray across
multiple accounts, successfully compromises one, then accesses the domain
controller via RDP.

**Scenario 2 — Lateral Movement via RDP**
A compromised internal host establishes RDP connections to high-value servers,
with anomalous process execution on the destination hosts.

**Scenario 3 — Data Exfiltration**
A user account transfers an unusually large volume of data to an external IP
associated with known C2 infrastructure over an extended period.

**Scenario 4 — Privilege Escalation via Scheduled Task**
A low-privilege account creates a scheduled task that runs a payload as
SYSTEM, followed by persistence mechanisms being established.

**Scenario 5 — Phishing → Malware Execution Chain**
A user opens a malicious email attachment, triggering a Word macro that
spawns PowerShell, which downloads and executes a payload, establishing C2
communication.

---

## The UI

The interface is a SOC dashboard. The left sidebar is an alert queue showing
all available alerts with severity indicators and investigation status (queued,
investigating, done). The sidebar has three tabs at the top for the three
input modes.

The main panel on the right shows the active investigation. At the top is a
collapsible "Agent reasoning" section — collapsed by default so the UI looks
clean and professional, but expandable to show the live thought stream step by
step. Below that are three output tabs: Tier 1 verdict, Tier 2 narrative, and
MITRE ATT&CK map. A model badge in the top right shows which LLM is active.

The reasoning panel is the "wow" feature — it shows the agent's thought
process in real time as it queries each tool and draws conclusions. Each
thought step appears as it streams in.

---

## The three input modes

**Mode 1 — Scenario Library (build first)**
A grid of pre-built attack scenario cards. The user clicks a scenario and the
system loads its log data and fires the alert automatically. Zero friction.
This is the primary demo mode.

**Mode 2 — Paste Alert JSON (build second)**
The user pastes a small alert JSON object — just the trigger fields like alert
type, source IP, target user, and timestamp. The system maps these fields to
query the right logs automatically. This is realistic — it matches the exact
format a real SIEM webhook sends.

**Mode 3 — Live Simulation (build if time permits)**
A background process fires alerts from the library automatically every 30–60
seconds, filling the alert queue. The agent investigates each one. This is
optional and only built if time allows.

---

## Tech stack

- Backend: Python with FastAPI, fully async, SSE for real-time streaming
- Frontend: React with Vite and Tailwind CSS
- LLM: OpenRouter API — default model is GLM-5 (from Zhipu AI / Z.ai),
  model is a runtime parameter so any OpenRouter model can be used
- Agent pattern: Custom ReAct loop in pure Python — no agent framework
- Data: Simulated JSON files — no external APIs, no database needed
- Deployment: Backend on Render, frontend on Vercel

---

## Hard constraints — these are non-negotiable

- Do NOT use LangChain, LangGraph, CrewAI, or any agent framework. The
  ReAct loop is hand-written in pure Python. This is an explicit design
  decision — the simplicity is part of the academic contribution.
- Do NOT connect to any real external security APIs or live data sources.
  All data is simulated.
- Do NOT hardcode any API keys. All secrets come from environment variables.
- The agent's thought steps MUST stream to the frontend in real time via SSE.
  This is the core demo feature and cannot be replaced with polling.
- The system must be fully deployable on Render (backend) and Vercel
  (frontend) with no paid tiers required.
- Windows development environment (WSL2).

---

## Team

Ibrahim — solo developer on all code. Two-month timeline to demo day.
The project needs to be impressive, well-structured, and fully functional.
Quality over quantity — a clean, working system beats a half-built one.