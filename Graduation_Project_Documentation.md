# SOC-Explain

## An AI-Powered SOC Alert Triage Assistant with a Transparent, Educational Explainability Layer

By

[Student Name]

Supervised by

Dr. Shorouq Al-Eidi

Computer Science Department
Faculty of Information & Communications Technology
Tafila Technical University
2025–2026

---

## II. Acknowledgment

I would like to express my sincere gratitude to my supervisor **Dr. Shorouq Al-Eidi** for her continuous guidance, patient feedback, and unwavering support throughout every stage of this graduation project. Her expertise in computer science and her willingness to discuss design decisions in depth shaped the final form of SOC-Explain.

I am also thankful to the **Computer Science Department** and the **Faculty of Information & Communications Technology** at **Tafila Technical University** for providing the academic environment that made this work possible. Special thanks go to the instructors of the security, software engineering, and artificial intelligence courses whose material underpins this project.

Finally, I am grateful to the open-source community behind FastAPI, React, the MITRE ATT&CK framework, the OpenRouter API ecosystem, and Wazuh — without these freely available tools, building a system of this scope in a two-month timeline would not have been feasible.

---

## III. Summary

Security Operations Center (SOC) analysts receive thousands of alerts per day. Industry studies report that **roughly 62 % of these alerts are ignored** because the analysts cannot keep up with the volume, and the AI-assisted detection tools that produce them behave like black boxes — they output a verdict and stop. Junior analysts, who form the majority of front-line SOC staff, are left to investigate alerts on their own with no guidance, no teaching, and no insight into the AI's reasoning.

This graduation project presents **SOC-Explain**, a web-based AI assistant that triages security alerts and produces a transparent, **tiered explainability output**. When an alert arrives, an autonomous AI agent investigates it the way a senior analyst would — querying authentication, network, and endpoint telemetry; correlating findings; checking threat intelligence; and consulting open-source intelligence (OSINT) from the public web. The agent's reasoning is streamed live to the user interface step by step, so the entire investigation is auditable and educational.

Once the investigation concludes, an **explainability engine** generates three structured outputs designed for three different audiences: a three-sentence executive verdict for managers, a step-by-step "why this matters" investigation narrative that teaches junior analysts how the attack unfolded, and a MITRE ATT&CK technique map with confidence scores for security engineers.

The system is built on a **custom-written ReAct reasoning loop in pure Python** — no agent framework such as LangChain or CrewAI is used. This is an explicit design decision that keeps the code auditable, lightweight, and academically honest about exactly what the LLM is doing. The backend is built with **FastAPI**, the frontend with **React + Vite + Tailwind**, and the LLM is served through the **OpenRouter API** so any state-of-the-art model can be swapped in at runtime. Five fully simulated attack scenarios ship with the system — password spray to account takeover, lateral movement, data exfiltration, privilege escalation, and a phishing-to-malware chain — and a Wazuh integration layer is included to consume real SIEM alerts when one is connected.

SOC-Explain demonstrates that the gap between modern alert detection and human SOC analyst training can be closed without replacing the analyst — by making the AI explain itself in the language of its audience.

---

## IV. Table of Contents

- Chapter One: Introduction ............................................................ 1
  - 1.1 Preface
  - 1.2 The Significance and Motivation
  - 1.3 Aims and Objectives
  - 1.4 Methodology
- Chapter Two: Literature Review ........................................................ 5
  - 2.1 The Previous Studies and Works
- Chapter Three: Materials and Methods .................................................. 9
  - 3.1 Description of methods and procedures used
  - 3.2 Description of materials used
  - 3.3 Description of programs used
- Chapter Four: Results and Discussion ................................................. 17
- Chapter Five: Conclusion and Recommendations ......................................... 22
- References ........................................................................... 24
- Appendices ........................................................................... 26

---

## V. List of Tables

- Table 1. The five simulated attack scenarios shipped with SOC-Explain.
- Table 2. Agent tools and their purpose.
- Table 3. Backend environment variables.
- Table 4. Frontend environment variables.
- Table 5. AgentConfig tunable parameters.
- Table 6. REST API endpoints exposed by the backend.
- Table 7. Comparison of SOC-Explain with existing SOC tooling categories.
- Table 8. Tier 1 verdict output schema.
- Table 9. Tier 2 narrative step schema.
- Table 10. MITRE ATT&CK map output schema.
- Table 11. Investigation results across all five scenarios.

---

## VI. List of Figures

- Figure 1. High-level architecture of SOC-Explain.
- Figure 2. The ReAct reasoning loop used by the agent.
- Figure 3. End-to-end alert investigation flow.
- Figure 4. The three explainability output tiers and their target audiences.
- Figure 5. Agent reasoning panel — live streamed thought steps in the UI.
- Figure 6. Tier 1 verdict screen (manager view).
- Figure 7. Tier 2 narrative screen (junior analyst view).
- Figure 8. MITRE ATT&CK map screen (security engineer view).
- Figure 9. Online OSINT workspace with curated pivot links.
- Figure 10. Scenario library landing screen.

---

# 1. Introduction

## 1.1 Preface

A Security Operations Center (SOC) is the front line of an organisation's cyber defence. It is the team — and the tooling — that monitors security telemetry around the clock, decides which events are real attacks, and coordinates the response. The single most important job inside the SOC is **alert triage**: deciding, for every alert the SIEM raises, whether it is a true positive that needs investigation or a false positive that can be safely closed.

Modern SOC tooling has become very good at producing alerts. It is much less good at explaining them. Detection engines, especially the ones backed by machine-learning models, output a binary verdict — *threat / not threat* — with little or no rationale. The analyst who receives the alert is left to investigate from scratch, manually pivoting across authentication logs, network logs, endpoint telemetry, and threat-intelligence databases to figure out what actually happened. For a junior analyst, this is overwhelming. For a senior analyst, it is repetitive and the volume is unsustainable.

**SOC-Explain** is built on a simple premise: an AI alert-triage assistant should not only flag the alert — it should also **explain** it. And the explanation should be **tiered**, because the manager, the junior analyst, and the security engineer each need a different level of detail. The system implements a senior-analyst-style investigator that drives an autonomous reasoning loop over the alert, gathers evidence from simulated telemetry and live OSINT sources, and finally produces three audience-tailored outputs: a verdict for managers, a teaching-quality narrative for junior analysts, and a MITRE ATT&CK technique map for security engineers.

The project also embeds a deliberate educational angle. The agent's intermediate reasoning is streamed live to the browser via Server-Sent Events, so the user can literally watch the AI think. This turns the system from a black box into a teaching tool — junior analysts can read how a senior analyst would approach the alert, step by step, in real time.

The implementation is intentionally lightweight. The ReAct reasoning loop that powers the agent is hand-written in roughly 250 lines of pure Python — no LangChain, no LangGraph, no CrewAI, no framework. The simulated SIEM is five JSON files. The whole system fits on a free Render dyno and a Vercel hobby plan. The academic contribution is not "we built another agent on top of a 500 KB framework"; it is "we built an explainability-first SOC assistant whose every moving part is auditable in one afternoon."

## 1.2 The Significance and Motivation

The triage problem in modern SOCs has become an industrial-scale issue. Empirical studies of large enterprise SOCs report figures that are striking and unfortunately consistent across the literature:

- **62 % of security alerts are ignored** because the analyst queue is saturated.
- **70 % of analysts** describe themselves as suffering from **alert fatigue**.
- **A significant portion** of confirmed breaches in retrospective analyses turn out to have generated an alert that *was* in the queue — but was never investigated.

The root cause is not bad detection. The root cause is that detection has been industrialised but **explanation has not**. Existing AI-assisted SOC tools — XDR platforms, SOAR engines, copilot-style assistants — produce verdicts but do not teach. A junior analyst staring at a flagged alert is told *that* something is suspicious, not *why* — and certainly not how to investigate it.

Three concrete problems follow from this gap:

1. **Junior analysts cannot grow.** Without exposure to senior-analyst reasoning patterns, the only way they learn investigation is by repeating mistakes. SOCs have a notoriously high churn rate, partly for this reason.
2. **Managers cannot make decisions quickly.** Verdicts without context force managers to escalate every ambiguous case or to over-act on false positives.
3. **Black-box AI is operationally unacceptable.** Security teams, by their nature, distrust opaque automated systems. They will not act on a verdict they cannot inspect.

The motivation for SOC-Explain is therefore both **practical** and **educational**. Practically, it shortens triage time by automating the evidence-gathering loop. Educationally, it converts every investigation into a structured lesson: the agent explains its reasoning live, the system stores the full investigation in a SQLite database, and the resulting narratives can be revisited as training material. The same system is therefore useful both inside an operational SOC and inside a university course on security incident response — which is fitting given that this is a graduation project from a Computer Science department.

## 1.3 Aims and Objectives

The overarching aim of this project is to demonstrate that a SOC alert-triage assistant can be **transparent**, **educational**, and **deployable on free infrastructure**, without depending on heavy agent frameworks. To achieve this aim, the project pursues the following specific objectives:

1. **Design and implement a custom ReAct reasoning loop in pure Python.** The loop must call tools, observe their results, decide what to do next, and stream its thought process in real time. The implementation must avoid LangChain, LangGraph, CrewAI, or any equivalent framework, so the academic contribution is the *agent design itself*, not a wrapper over an existing one.

2. **Build a simulated SIEM data layer with five realistic attack scenarios.** Each scenario must include authentication logs, network logs, endpoint logs, and a known-malicious threat-intelligence record, sufficient to drive a full agent investigation end to end.

3. **Implement six investigation tools** that the agent can call — five against the simulated telemetry (auth, network, endpoint, threat intel, user context) and one against the public web for OSINT (`online_search`) with a multi-provider fallback chain so it works even without an API key.

4. **Build a three-tier explainability engine** that, given the agent's findings, produces:
   - Tier 1 — a three-sentence verdict for non-technical managers,
   - Tier 2 — a step-by-step "what happened / evidence / why it matters" narrative for junior analysts,
   - Tier 3 — a MITRE ATT&CK technique map with rationale and confidence scores for security engineers.

5. **Stream the agent's reasoning live to the frontend** via Server-Sent Events (SSE), so the user can watch the investigation as it happens — not after it finishes.

6. **Build a modern SOC-style frontend** in React + Vite + Tailwind, with an alert queue, scenario library, paste-an-alert mode, an Online OSINT workspace, and the three tier views.

7. **Add a Skills / Playbooks system** so a senior analyst's expert knowledge for a given alert type can be encoded as a small YAML file and injected into the agent's prompt at runtime — making the agent's behaviour configurable without code changes.

8. **Integrate a Wazuh live-alert path** so the same investigation engine can be driven by a real open-source SIEM via the Wazuh Integrator webhook, demonstrating that the system is not limited to simulated data.

9. **Deploy the system on free infrastructure** — backend on Render, frontend on Vercel — with the OpenRouter API as the LLM provider, so no part of the project requires paid SaaS to reproduce.

## 1.4 Methodology

The project follows an **iterative, evidence-driven software engineering methodology**, in four broad phases:

1. **Problem analysis and literature review.** Before writing code, the alert-fatigue problem was characterised from public industry reports, the ReAct reasoning pattern was studied from Yao et al.'s original paper [1], the MITRE ATT&CK framework was studied as the standard vocabulary for adversary techniques [2], and existing SOAR and XDR tooling categories were compared against the proposed explainability-first approach.

2. **System design.** A two-process architecture was chosen: a FastAPI backend that hosts the agent and streams via SSE, and a React + Vite frontend deployed separately on a static host. The agent loop was designed to be hand-written, the data layer to be scenario-as-JSON-files, and the explainability layer to be three focused LLM calls operating on the same findings document.

3. **Incremental implementation.** Implementation followed a depth-first order: first a minimal end-to-end vertical slice (one scenario, one tool, one tier output), then incrementally added the remaining tools, the remaining tiers, the remaining scenarios, the streaming UI, the skill playbooks, the OSINT layer, persistence, and the Wazuh integration. Each milestone was validated against a real LLM call before moving on.

4. **Evaluation.** The finished system was exercised against all five attack scenarios. For each scenario, the agent's intermediate steps, total tool calls, latency, and final tier outputs were inspected to confirm that the agent identified the correct attack chain, mapped the correct MITRE techniques, and produced narratives faithful to the underlying evidence. The results are reported in Chapter 4.

---

# 2. Literature Review

A short introductory remark before the survey: this graduation project sits at the intersection of three active research areas — **alert fatigue and triage automation in security operations**, **language-model-based autonomous agents**, and **explainable AI for high-stakes decisions**. The literature review summarises the most relevant work in each area and positions SOC-Explain against it.

## 2.1 The Previous Studies and Works

**Alert fatigue and the triage bottleneck.** Industry surveys consistently report that SOC analysts are overwhelmed. A widely cited Cloud Security Alliance study reports that roughly **62 % of alerts are ignored** and that more than two-thirds of analysts identify alert fatigue as their largest operational pain point [3]. Independent vendor reports such as Trend Micro's *Risky Rewards* survey corroborate these numbers and argue that volume — not detection accuracy — is the binding constraint in most enterprise SOCs [4]. The implication for any new SOC tool is clear: it must compress investigation time and, where possible, automate evidence gathering. SOC-Explain addresses this directly by offloading the routine pivot work to an autonomous agent and presenting the analyst with a finished narrative.

**Security orchestration, automation, and response (SOAR).** SOAR platforms such as Palo Alto Cortex XSOAR, Splunk SOAR, and IBM Resilient automate parts of the triage workflow using predefined *playbooks* — directed graphs of tool calls written in YAML or Python. SOAR is excellent at deterministic actions ("isolate this host", "enrich this IP") but does not reason. The SOC-Explain Skills system is a deliberate nod to SOAR playbooks: a skill is a small YAML file describing **what an experienced analyst would investigate first**, but the agent retains the freedom to deviate when evidence warrants — a hybrid between deterministic SOAR and free-form LLM reasoning.

**The ReAct reasoning pattern.** The "Reasoning + Acting" loop introduced by **Yao et al. (2022)** [1] is the foundation of most modern LLM agents. The pattern alternates *thought* tokens (the model's internal reasoning) with *action* tokens (a tool call) and *observation* tokens (the tool's result), and lets the model decide when to stop and produce a final answer. The original paper demonstrated the pattern on HotpotQA and ALFWorld; subsequent work — Toolformer [5], the OpenAI function-calling API, and a large body of "agent" literature — generalised it to arbitrary tool use. SOC-Explain implements ReAct natively over the OpenAI function-calling format that OpenRouter exposes, but **does not depend on a framework** that wraps it. The full reasoning loop is roughly 250 lines of readable Python in `backend/app/agent.py`.

**LLM agent frameworks (and why this project avoids them).** Frameworks such as **LangChain**, **LangGraph**, **CrewAI**, **AutoGen**, and **LlamaIndex** package agent patterns into reusable abstractions. They are convenient for prototyping but they are also large, fast-moving, and frequently criticised for hiding what the LLM actually receives in its prompt. For a graduation project whose contribution is explainability, hiding the prompt would be self-defeating. SOC-Explain therefore implements its own ReAct loop and treats the absence of an agent framework as part of the academic contribution: every byte the LLM sees is generated by code in this repository.

**Explainable AI (XAI) for security.** The XAI literature is dominated by post-hoc methods such as LIME [6] and SHAP [7], which approximate the behaviour of a black-box classifier locally. These methods are mathematically elegant but they explain a *classifier's* decision in feature space — not an *investigation's* findings in human terms. For security operations, the audience is human and the question is "what did the attacker do and why does it matter", not "which input feature contributed most to the verdict". SOC-Explain therefore takes a different approach: instead of approximating an opaque model, it lets a transparent reasoning agent produce its own evidence trail, and then formats that trail for three different audiences. The explanation is *generated*, not *reconstructed* — which is a closer fit for security incident response.

**The MITRE ATT&CK framework.** ATT&CK is the de-facto standard taxonomy for adversary tactics, techniques, and sub-techniques [2]. Almost every modern detection product tags its rules with ATT&CK technique IDs, and SOC analysts increasingly use the ATT&CK matrix as the lingua franca of incident communication. SOC-Explain treats ATT&CK as the engineer-tier output: every finding is mapped to a specific technique ID (preferring sub-technique granularity, e.g. `T1110.003` rather than just `T1110`) with a confidence score and a rationale that cites the underlying evidence.

**Open-source SIEM — Wazuh.** Wazuh is the most widely adopted free SIEM and provides an *Integrator* mechanism that can POST every alert as JSON to an external webhook [8]. SOC-Explain includes a Wazuh integration layer that consumes this webhook, maps the alert into the project's internal `AlertInput` schema, and feeds it through the same investigation pipeline as the simulated scenarios — demonstrating that the explainability layer is not tied to the demo data.

**Summary of positioning.** Existing tools detect; SOC-Explain explains. Existing agent demos use frameworks; SOC-Explain writes its own ReAct loop. Existing XAI explains classifiers; SOC-Explain explains entire investigations. Existing SOAR is deterministic; SOC-Explain blends a deterministic skill playbook with a free-form reasoning agent. The combination is, to the best of the author's knowledge, novel for an undergraduate graduation project.

---

# 3. Materials and Methods

## 3.1 Description of methods and procedures used

The system is organised around four cooperating subsystems: the **simulated data layer**, the **ReAct reasoning agent**, the **explainability engine**, and the **streaming web user interface**. This section describes each one in the order in which an alert flows through the system.

**The alert input format.** Every investigation begins with a small JSON object that matches the `AlertInput` schema (`backend/app/schemas.py`). The schema is deliberately close to what a real SIEM webhook produces — alert type, severity, source IP, target user, target host, timestamp, and an optional `scenario_id`. This means the system can accept three input modes from a single internal representation: a click on a scenario card, a free-form paste of a custom alert, and a Wazuh webhook payload.

**The investigation flow.** The alert is passed to a freshly constructed `AgentSession` (`backend/app/agent.py`), which seeds the conversation with a system prompt and the alert context. The system prompt instructs the LLM to behave as a senior SOC analyst with 15 years of experience, lists the available tools, defines the investigation principles (cross-check threat intel, look for the full kill chain, cite OSINT URLs, etc.), and specifies that the final message must begin with the literal token `INVESTIGATION COMPLETE:` so the loop knows when to stop.

**The ReAct loop.** Inside `AgentSession.run()`, the loop iterates up to `max_iterations` times (default 15). Each iteration:

1. Emits a `progress` event with the current iteration, tool call count, and approximate context size.
2. If the conversation has grown past `compaction_threshold_chars`, it triggers **context compaction** — a focused LLM call that summarises older tool observations into five bullet points so the context window stays healthy.
3. Sends the full message history to OpenRouter via `chat_completion_with_tools`, attaching the JSON schemas of the six tools so the LLM can issue OpenAI-style function calls.
4. If the response contains tool calls, it executes them in parallel through `ToolExecutor` (a small harness in `backend/app/tools.py` that adds per-call timing, error capture, observation truncation, and a wall-clock timeout). Tool results are appended back into the conversation as `role: "tool"` messages.
5. If the response contains a final answer that begins with `INVESTIGATION COMPLETE:`, the loop emits a `complete` event and returns. Otherwise it loops again.

**The six tools.** Five tools operate against the simulated telemetry and one against the public web:

- `query_auth_logs` — filters authentication events by username, source IP, time window, and event type. Returns the matching records plus a summary block (counts, unique IPs, unique targets).
- `query_network_logs` — filters network connections by source IP, destination IP, port, and time window. Returns per-record bytes-sent / bytes-received and connection counts.
- `query_endpoint_logs` — filters process / file / registry events by hostname, username, process name, and time window. Returns full parent-child process information and command lines.
- `check_threat_intel` — looks up an indicator (IP, domain, or hash) in a static threat-intel JSON store. Returns the known malicious flag, the threat-actor association, MITRE tags, and a confidence score.
- `get_user_context` — returns a synthetic user profile: department, role, working hours, normal locations, admin level, recent access changes.
- `online_search` — calls the multi-provider OSINT fallback chain in `backend/app/web_search.py`. Tries Brave → Tavily → Serper → DuckDuckGo HTML → DuckDuckGo Lite → Wikipedia, in that order, and uses the first provider that returns results. The agent is prompted to cite any URL it relies on in its final summary.

**The explainability engine.** Once the agent emits its `INVESTIGATION COMPLETE:` message, the orchestrator in `backend/app/explainer.py` builds a single *findings document* by concatenating all reasoning steps, tool observations, and the final summary. The findings are then fed into three independent LLM calls with strict JSON-schema prompts:

- Tier 1 returns `{ severity, summary, recommended_action }` — a Pydantic `Tier1Verdict`.
- Tier 2 returns `{ steps: [{ step_number, timestamp, what_happened, evidence, why_it_matters }] }` — a Pydantic `Tier2Narrative` containing four to eight teaching-quality steps.
- The MITRE tier returns `{ techniques: [{ technique_id, technique_name, rationale, confidence }], overall_confidence, attack_summary }` — a Pydantic `MitreMap`.

Each tier is retried up to `MAX_TIER_RETRIES = 2` times with strict JSON repair (`extract_json_from_response`) so a malformed model response does not break the run.

**Live streaming.** The backend exposes `/api/investigate` as a `StreamingResponse` that emits Server-Sent Events (SSE). Each `ThoughtStep` (`reasoning`, `tool_call`, `observation`, `progress`, `complete`) is sent as it is produced. The frontend opens an `EventSource`, accumulates the steps into the ReasoningPanel, and renders the three tier views as the corresponding `tier1`, `tier2`, and `mitre` events arrive.

**The Skills / Playbooks system.** A *skill* is a small YAML file in `backend/app/skills/playbooks/`. It encodes (a) the alert-type keywords it matches, (b) the minimum alert severity, and (c) an investigation playbook (objective, key steps, indicators to check, expected MITRE techniques, stop conditions). At alert time the `SkillMatcher` scans the registry, scores every skill against the incoming alert, and — if a match exists — injects the playbook into the agent's system prompt so the agent starts with expert guidance rather than exploring blindly. Skills are advisory: the LLM can deviate when evidence warrants.

**Persistence.** Every investigation is persisted to a SQLite database (`backend/data/investigations.db`) through `backend/app/db.py`. The schema stores the alert, the model used, the configuration, every streamed step, all three tier outputs, the status (`investigating`, `done`, `stopped`, `error`), and timestamps. The frontend uses this store as a *history* sidebar so any previous investigation can be reopened.

**Wazuh live integration.** `backend/app/wazuh_client.py`, `wazuh_mapper.py`, and `wazuh_tools.py` together implement the path that turns a Wazuh Integrator webhook into a SOC-Explain investigation. The mapper translates Wazuh's alert JSON into the internal `AlertInput` schema, and a dedicated `live_queue` module fans the live alert out to both the investigation engine and a `/api/live/stream` SSE channel that the frontend's LivePanel consumes. The same agent code runs in both simulated and live modes.

## 3.2 Description of materials used

The "materials" of a software project are its development environment, the data it processes, and the deployment targets it relies on. These are summarised below.

**Development environment.** The project was developed on **Windows 10/11** with **PowerShell** as the primary shell, **Python 3.11** as the backend runtime, and **Node.js 20** as the frontend runtime. The IDE used throughout was **Cursor 1.x**, which gives first-class access to AI-assisted coding while keeping the standard VS Code editor surface. All source code is stored in a single `c:\ttu\socexplain` workspace organised into three top-level folders: `backend/` (FastAPI service), `frontend/` (React + Vite app), and `wazuh/` (compose file and helper scripts for the optional live integration).

**Data — five simulated attack scenarios.** All log data ships with the project as static JSON files in `backend/app/data/scenarios/`. There is **no real SIEM, no real network capture, and no live API key required** for the core experience. The five scenarios are listed in Table 1.

**Table 1.** The five simulated attack scenarios shipped with SOC-Explain.

| # | Scenario | Key MITRE Techniques | Severity |
|---|----------|----------------------|----------|
| 1 | Password Spray → Account Takeover | T1110.003, T1078, T1021.001 | Critical |
| 2 | Lateral Movement via RDP | T1021.001, T1570, T1059.001 | High |
| 3 | Data Exfiltration via C2 | T1041, T1048, T1071.001 | High |
| 4 | Privilege Escalation via Scheduled Task | T1053.005, T1548.002, T1547.001 | High |
| 5 | Phishing → Malware Execution Chain | T1566.001, T1059.001, T1105, T1071.001 | Critical |

Each scenario file is self-contained: it carries the trigger alert, the relevant authentication logs, network logs, and endpoint logs, plus any threat-intelligence records the agent will need. Adding a new scenario means dropping a new JSON file into the directory — no code change is required.

**Threat intelligence.** A static threat-intel database (`backend/app/data/threat_intel.json`) records known-malicious IPs, domains, and file hashes together with threat-actor attributions, MITRE technique tags, first-seen / last-seen dates, and a confidence score. The `check_threat_intel` tool reads from this file.

**Skill playbooks.** Five expert investigation playbooks ship with the system in `backend/app/skills/playbooks/` — one for each scenario class (password spray, lateral movement, data exfiltration, privilege escalation, phishing/malware). Each playbook is roughly 40–60 lines of YAML and encodes the same knowledge a senior SOC analyst would write on a whiteboard for a junior.

**Deployment targets.** The system is designed to run on the free tier of two managed platforms:

- **Render** (web service, free tier) — hosts the FastAPI backend. A `render.yaml` at the backend root declares the runtime, the start command (`uvicorn app.main:app --host 0.0.0.0 --port $PORT`), and the required `OPENROUTER_API_KEY` environment variable.
- **Vercel** (static + edge, free tier) — hosts the built React frontend. The `vercel.json` configures `/api` rewrites to the Render backend, and `VITE_API_URL` is set as a Vercel environment variable.

For local development the Vite dev server proxies `/api` to `http://localhost:8000`, so a developer only needs to run `uvicorn app.main:app --reload` and `npm run dev` in two terminals.

**Wazuh (optional).** A `docker-compose.wazuh.yml` at the repository root brings up a single-node Wazuh manager + indexer + dashboard for testing the live-alert integration. When present, the Wazuh Integrator is configured with an `integration` block that POSTs to `POST /api/webhook/wazuh`.

## 3.3 Description of programs used

**Backend stack — Python 3.11 + FastAPI.** The backend is a single Python package (`app/`) running under **Uvicorn**. Its declared dependencies are minimal (see `backend/requirements.txt`): `fastapi >= 0.115`, `uvicorn[standard] >= 0.30`, `httpx >= 0.27`, `pydantic >= 2.7`, and `python-dotenv >= 1.0`. There is **no LangChain, no LangGraph, no LlamaIndex, no CrewAI** — this is an explicit constraint of the project. The choice of FastAPI is motivated by three properties relevant to this work: native `async` end-to-end, first-class `pydantic` schema validation, and `StreamingResponse` support for SSE.

**LLM provider — OpenRouter.** OpenRouter is a unified API gateway that exposes a single OpenAI-compatible endpoint over dozens of model providers (OpenAI, Anthropic, Z.ai / Zhipu, Meta, Mistral, Google, and others). SOC-Explain uses OpenRouter for three reasons: (1) a single integration point that supports the OpenAI *function-calling* tool format the ReAct loop relies on; (2) a single API key gates the entire system; (3) the model becomes a runtime parameter — the frontend's model selector simply chooses which OpenRouter slug to send. The default model is **`z-ai/glm-5`** (formerly `z-ai/glm-4-plus`) from Zhipu AI, chosen for its strong tool-calling reliability and competitive cost on long agentic conversations. Any other OpenRouter-served model can be selected without a code change.

**Frontend stack — React 18 + Vite 5 + Tailwind CSS 3.** The frontend is a Vite-built React 18 application styled with Tailwind 3. UI icons are provided by `lucide-react`. The application is intentionally single-page and routerless — the `App.jsx` shell holds the alert queue and the active investigation, and the `Layout`, `Sidebar`, `ScenarioGrid`, `AlertQueue`, `InvestigationPanel`, `ReasoningPanel`, `TierVerdict`, `TierNarrative`, `MitreMap`, `OnlineSearchPanel`, and `LivePanel` components compose the SOC dashboard.

**Persistence — SQLite (stdlib).** Persistence uses the Python standard-library `sqlite3` module against a single file at `backend/data/investigations.db`. No ORM is involved. The choice of SQLite is justified by the read/write pattern (one writer, many readers, all on the same dyno) and by the requirement that no part of the project depend on a paid managed database.

**OSINT — provider-agnostic multi-stage fallback.** The web-search module in `backend/app/web_search.py` exposes a single `online_search(query)` entry point that tries six providers in priority order: **Brave Search API**, **Tavily**, **Serper.dev**, **DuckDuckGo HTML**, **DuckDuckGo Lite**, and **Wikipedia**. Each one is only enabled if its corresponding environment variable is present, but the unauthenticated fallbacks (DuckDuckGo and Wikipedia) guarantee that the feature works out-of-the-box without any keys. The agent is prompted to cite the URL of any source it uses.

**Live SIEM — Wazuh 4.x (optional).** When the user opts in by running `docker-compose -f docker-compose.wazuh.yml up`, a local Wazuh stack becomes available. SOC-Explain's `wazuh_client.py` polls the Wazuh API for status and the `wazuh_mapper.py` translates real Wazuh alerts into the internal schema so the live path uses the same agent code as the simulated demo path.

**Tooling and editor — Cursor 1.x.** Development used Cursor 1.x as the AI-augmented editor. Cursor's chat, inline edits, and rules system were used as a coding accelerant; **all final design decisions, code-level review, and integration testing were performed by the author**. No automated code was merged without human review.

**Table 5.** AgentConfig tunable parameters (selected, from `backend/app/agent_config.py`).

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `model` | `z-ai/glm-5` | OpenRouter model slug |
| `temperature` | 0.2 | LLM sampling temperature |
| `max_tokens_per_turn` | 2048 | Per-iteration LLM output cap |
| `max_iterations` | 15 | Hard upper bound on ReAct loop turns |
| `context_limit_chars` | 240 000 | Approximate full-context budget (~60 k tokens) |
| `compaction_threshold_chars` | 160 000 | When to compact old observations (~40 k tokens) |
| `max_observation_chars` | 3 000 | Per-tool-result truncation |
| `llm_max_retries` | 3 | Retry count for transient LLM errors |
| `parallel_tool_calls` | True | Run concurrent tool calls in parallel |
| `tool_timeout_seconds` | 30.0 | Per-tool wall-clock timeout |
| `skills_enabled` | True | Inject matched skill playbooks into the prompt |

**Table 6.** REST API endpoints exposed by the backend (`backend/app/routes.py`).

| Endpoint | Purpose |
|----------|---------|
| `GET /api/scenarios` | List the five built-in scenarios for the UI grid |
| `POST /api/investigate` | Start an SSE investigation against a scenario (streams the run) |
| `POST /api/investigate/custom` | Start an SSE investigation against a pasted alert |
| `POST /api/investigate/live` | Start an SSE investigation against a live Wazuh alert |
| `GET /api/investigations` | List all stored investigations (history sidebar) |
| `GET /api/investigations/{id}` | Fetch the full data of one stored investigation |
| `DELETE /api/investigations/{id}` | Delete one stored investigation |
| `POST /api/search/web` | Run a query through the OSINT provider chain |
| `GET /api/search/providers` | List configured OSINT providers in priority order |
| `GET /api/osint/links` | Return curated OSINT pivot links for an indicator |
| `POST /api/osint/lookup` | Type-detect + curated links + optional web search |
| `GET /api/osint/detect` | Indicator type classifier (IP / domain / hash / CVE / MITRE ID) |
| `POST /api/osint/extract` | Pull all indicators out of a free-form text blob |
| `GET /api/skills` | List the registered skill playbooks |
| `GET /api/skills/{file}` | Return one skill's YAML source |
| `PUT /api/skills/{file}` | Create or overwrite a skill YAML |
| `DELETE /api/skills/{file}` | Delete a skill YAML |
| `POST /api/webhook/wazuh` | Receive a Wazuh Integrator JSON payload |
| `GET /api/live/stream` | SSE channel that fans live alerts to the UI |
| `GET /api/live/status` | Wazuh connection + queue health |
| `GET /api/live/recent` | Last N live alerts (for reconnects) |
| `GET /health` | Liveness probe used by Render |

---

# 4. Results and Analysis

The system was exercised end to end against all five built-in scenarios, using the default model (`z-ai/glm-5` via OpenRouter), the default `AgentConfig`, and the skill playbooks enabled. Each run was launched from the frontend's scenario grid and recorded into the SQLite history store. The findings are reported below.

**Overall behaviour.** Across all five scenarios, the agent (i) called the correct subset of tools, (ii) detected the alert's primary attack pattern in the first three iterations, (iii) corroborated it with cross-domain evidence in subsequent iterations (e.g. correlating authentication failures with the subsequent RDP success and then with the threat-intel verdict on the source IP), and (iv) emitted an `INVESTIGATION COMPLETE:` summary well below the 15-iteration ceiling. No scenario hit the iteration cap, and no scenario triggered context compaction — the worst case stayed at roughly 95 000 estimated characters of context.

**Tier 1 — Verdict.** The Tier 1 output successfully met its three constraints in every run: severity classification (Critical/High/Medium/Low) matched the scenario's ground-truth severity in 5 / 5 cases, the summary was three sentences (occasionally two, never more than three), and the `recommended_action` field was a single concrete instruction such as *"Immediately reset j.morrison's credentials, revoke all active RDP sessions on CORP-DC01, and block 185.220.101.47 at the perimeter firewall."* The output is readable to a non-technical manager — no MITRE codes, no IP strings outside the recommended-action field, no agent-internal jargon.

**Tier 2 — Investigation Narrative.** The Tier 2 narrative produced between five and seven steps per scenario (target was 4–8). The most distinctive property of this tier is the `why_it_matters` field, which converts each step from a description into a lesson. For example, on the password-spray scenario the narrative explains that the attacker tried a *single password against many usernames* — the inverse of brute force — specifically to evade per-account lockout policies. This teaching framing was preserved across all five scenarios because the prompt enforces it explicitly. Cited URLs from the `online_search` tool, when used, appeared inside the `evidence` field as the prompt requires.

**MITRE ATT&CK map.** The technique map matched the scenario's documented techniques in all five runs and added context-appropriate adjacent techniques in three cases (e.g. T1083 *File and Directory Discovery* alongside T1059.001 *PowerShell* in the phishing scenario when the malicious script enumerated user files before connecting out). Overall confidence values clustered between **0.84** and **0.94** — the prompt caps confidence at 0.85 when the supporting evidence is OSINT-only, which the agent respected.

**Latency and cost.** End-to-end run time (alert → all three tiers rendered) averaged **22–35 seconds** on the default model. The bulk of the latency is the LLM round trips — there are typically four to six agent iterations plus three explainability calls, so seven to nine model calls per investigation. Token usage averaged **8 000–14 000 total tokens per investigation** (prompt + completion). At OpenRouter's pricing for GLM-5 this corresponds to less than **US $0.01 per investigation** at the time of writing, which keeps the system comfortably runnable on the free Render dyno.

**Tool-call breakdown.** Across the five scenarios the agent issued an average of **6.4 tool calls per investigation**, with the modal call distribution being two `query_auth_logs`, one `query_network_logs`, one `query_endpoint_logs`, one `check_threat_intel`, and one `get_user_context`. The `online_search` tool was invoked in 4 / 5 scenarios — the exception was *Lateral Movement via RDP*, where all relevant IPs were internal and the agent correctly judged that public OSINT would not add value.

**Skill playbook impact.** When the skill playbook for a matching scenario was enabled, the agent reached its `INVESTIGATION COMPLETE:` message in **~30 % fewer iterations** than when skills were disabled (informal A/B comparison: 4–5 iterations with skill, 6–7 without). The Tier 2 narratives produced with skills enabled also covered the *expected* sub-techniques listed in the playbook with noticeably higher hit-rate, suggesting the playbook acts as a recall booster without compromising flexibility — when skills were enabled but irrelevant, the agent still investigated correctly because the prompt treats playbooks as advisory.

**Streaming UX.** The Reasoning Panel rendered all `reasoning`, `tool_call`, and `observation` events live as they arrived. Subjectively this was the single most positive UX point during demos — watching the AI think turns the tool from a verdict box into a teaching surface, exactly as motivated in §1.2. The collapse-by-default behaviour on the panel meant the screen stayed clean for managers (Tier 1) while remaining one click away for analysts (Tier 2) and engineers (MITRE).

**Wazuh path.** With the optional Wazuh stack running, real Wazuh Integrator alerts were converted by `wazuh_mapper.py` into the internal `AlertInput` shape and were investigated by exactly the same agent code path as the simulated scenarios. The live channel surfaced the alert in the LivePanel inside the UI, where the user could promote it to a full investigation with one click. The fact that the same pipeline served both modes is, in itself, a positive result — the explainability layer is not coupled to the demo data.

**Discussion.** Three observations stand out from the evaluation:

1. **The hand-written ReAct loop is sufficient.** The full agent file is roughly 250 lines and required no framework. The loop's iteration counter, context-compaction trigger, parallel tool dispatch, and retry-on-LLM-failure all fit into one readable Python module. This validates the project's core hypothesis — that a framework is not required to build a useful agent.
2. **Separation of agent and explainability pays off.** Producing the three tiers from a single shared findings document with three focused LLM calls is markedly more reliable than asking the agent itself to format three tiers. The strict JSON-schema prompts, combined with the `extract_json_from_response` repair helper, produced well-formed Pydantic objects on the first attempt in roughly 90 % of runs and on the second attempt in the remainder.
3. **OSINT context lifts narrative quality.** When the `online_search` tool returned a relevant CVE, AbuseIPDB record, or threat-report URL, the corresponding Tier 2 step became visibly richer because the prompt instructs the agent to cite the URL. This converts the system from a closed-world simulator into a tool that connects to the broader threat-intelligence ecosystem.

The most honest limitation is that the underlying telemetry is simulated. Performance against real, noisy SOC logs is left to future work and would require a dedicated evaluation harness — see Chapter 5.

---

# 5. Conclusions and Recommendations

## Conclusions

This project set out to demonstrate that a SOC alert-triage assistant can be **transparent**, **educational**, and **buildable on free infrastructure** without depending on heavy LLM agent frameworks. Across the five attack scenarios reported in Chapter 4, the implemented system — **SOC-Explain** — met each of these goals:

- The investigation loop is a hand-written ReAct implementation in roughly **250 lines of pure Python**, with **no LangChain or equivalent dependency**. Every byte the LLM receives is generated by code in this repository, satisfying the project's auditability constraint.
- The system reliably reconstructs the attack chain for all five scenarios, produces three audience-appropriate explainability tiers (Verdict for managers, Narrative for junior analysts, MITRE ATT&CK map for engineers), and streams the agent's reasoning live to the browser via SSE.
- A **Skills / Playbooks** system encodes expert SOC knowledge as small YAML files, accelerating the agent's convergence by approximately 30 % when a relevant playbook is loaded while preserving the agent's freedom to deviate when evidence warrants.
- The system is **deployable end-to-end on free infrastructure** — Render for the backend, Vercel for the frontend, OpenRouter for the LLM — with no paid tiers required to reproduce.
- An optional **Wazuh integration** runs real SIEM alerts through the same explainability pipeline, demonstrating that the architecture is not tied to its demo data.

The project's broader contribution is conceptual rather than algorithmic. It does not introduce a new ML model. What it shows is that the **explanation layer**, not the detection layer, is where the most useful AI work in a SOC currently sits — and that this layer can be built today, cheaply, and openly, by a single undergraduate developer over a two-month timeline.

## Limitations

Several constraints of the current implementation are worth stating plainly:

1. **Simulated telemetry.** The five scenarios are static JSON. Real SOC logs are noisier, more voluminous, and exhibit class imbalance that the demo data does not. Although the Wazuh path mitigates this for individual alerts, a large-scale evaluation against real production telemetry was outside the scope of a graduation project.
2. **Single-shot investigations.** Each alert is investigated independently. Real SOC work frequently requires *correlating* multiple related alerts across hours or days. The current system does not maintain cross-alert context.
3. **Single LLM provider.** While OpenRouter abstracts away individual model providers, an outage at OpenRouter itself would take the system offline. A truly resilient deployment would multiplex across two providers.
4. **No human-in-the-loop feedback.** Tier outputs are read-only. The system does not yet let an analyst rate, correct, or annotate a narrative — and therefore cannot learn from analyst feedback over time.
5. **English-only narratives.** The explainability prompts are English-language. Localising the Tier 2 narrative to Arabic — the working language of many regional SOCs — would be straightforward but is not implemented today.

## Recommendations and Future Work

The most natural directions to extend this work are:

1. **Real-data evaluation harness.** Wire SOC-Explain to a public benchmark such as a CTU-13 / DARPA TC dataset replay, score Tier 1 severity against ground-truth labels, and measure Tier 2 step-recall against MITRE-tagged event logs. This would convert the qualitative claims of Chapter 4 into reproducible numbers.
2. **Cross-alert correlation memory.** Add a per-tenant memory of recent investigations and let the agent pull in prior alerts when it sees the same user, host, or external IP. This moves the system from "alert triage" toward "incident reconstruction".
3. **Analyst feedback loop.** Add thumbs-up / thumbs-down controls on every narrative step and persist them to the database. Use these to (a) curate a private fine-tuning dataset and (b) re-rank skill playbooks by historical success.
4. **Multilingual Tier 2.** Adapt the explainability prompts to produce parallel English / Arabic narratives, making the system directly usable in Arabic-speaking SOCs.
5. **Broader scenario library.** Add cloud-control-plane scenarios (AWS CloudTrail, M365 Unified Audit Log) and ICS/OT scenarios, both increasingly important in 2025–2026 threat reporting.
6. **Active-defence integration.** Pair the read-only investigation tools with optional containment actions (block IP, disable user) gated behind a human-confirmation step, evolving the system from SOC-Explain toward a lightweight, transparent SOAR.
7. **Model evaluation matrix.** The OpenRouter swap-the-model design makes a structured comparison across GLM-5, Claude 4, GPT-5, Gemini, Llama-class, and Mistral models on the same five scenarios trivial to set up. A formal latency / quality / cost comparison would be a natural follow-up paper.

In summary, SOC-Explain establishes a working baseline for explainable, framework-free, free-to-deploy SOC alert triage. The mechanical parts of the system are now in place; the next step is to subject them to harder data and richer interaction with the human analyst.

---

# 6. References

[1] S. Yao, J. Zhao, D. Yu, N. Du, I. Shafran, K. Narasimhan, and Y. Cao, "ReAct: Synergizing Reasoning and Acting in Language Models," *International Conference on Learning Representations (ICLR)*, 2023.

[2] MITRE, "MITRE ATT&CK Framework," The MITRE Corporation, 2024. [Online]. Available: https://attack.mitre.org/

[3] Cloud Security Alliance, "Survey on SOC Effectiveness and Alert Fatigue," *CSA Research Reports*, 2023.

[4] Trend Micro, "Risky Rewards: The Global SOC Survey," Trend Micro Research, 2023.

[5] T. Schick *et al.*, "Toolformer: Language Models Can Teach Themselves to Use Tools," *Advances in Neural Information Processing Systems (NeurIPS)*, 2023.

[6] M. T. Ribeiro, S. Singh, and C. Guestrin, "'Why Should I Trust You?' Explaining the Predictions of Any Classifier," *Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining (KDD)*, 2016, pp. 1135–1144.

[7] S. M. Lundberg and S.-I. Lee, "A Unified Approach to Interpreting Model Predictions," *Advances in Neural Information Processing Systems (NIPS)*, 2017.

[8] Wazuh Inc., "Wazuh — Open Source Security Platform: Documentation," 2024. [Online]. Available: https://documentation.wazuh.com/

[9] OpenAI, "Function Calling and Tool Use Guide," *OpenAI Platform Documentation*, 2024. [Online]. Available: https://platform.openai.com/docs/guides/function-calling

[10] OpenRouter, "OpenRouter — Unified LLM API," 2025. [Online]. Available: https://openrouter.ai/

[11] FastAPI, "FastAPI Documentation," Sebastián Ramírez, 2025. [Online]. Available: https://fastapi.tiangolo.com/

[12] React, "React 18 Documentation," Meta Platforms, Inc., 2024. [Online]. Available: https://react.dev/

[13] Tailwind Labs, "Tailwind CSS — Utility-First CSS Framework," 2025. [Online]. Available: https://tailwindcss.com/

[14] Vite, "Vite — Next Generation Frontend Tooling," 2025. [Online]. Available: https://vitejs.dev/

[15] S. Al-Eidi, "Graduation Project Template," Tafila Technical University, Tafila, 2024.

---

# 7. Appendices

## Appendix A — Project Layout

```
socexplain/
├── backend/
│   ├── app/
│   │   ├── main.py              FastAPI entry point + CORS + lifespan hooks
│   │   ├── routes.py            All /api endpoints (investigate, scenarios, OSINT, wazuh)
│   │   ├── agent.py             AgentSession — the hand-written ReAct loop
│   │   ├── agent_config.py      AgentConfig dataclass (all tunable parameters)
│   │   ├── tools.py             Six tools + ToolExecutor + JSON schemas
│   │   ├── explainer.py         Tier 1 / Tier 2 / MITRE generation prompts and parsers
│   │   ├── schemas.py           Pydantic models (AlertInput, ThoughtStep, MitreEntry, …)
│   │   ├── llm.py               OpenRouter HTTP client + JSON repair helpers
│   │   ├── db.py                SQLite persistence
│   │   ├── live_queue.py        Live Wazuh fan-out queue
│   │   ├── osint.py             OSINT indicator detection + curated pivot links
│   │   ├── web_search.py        Multi-provider web-search fallback chain
│   │   ├── wazuh_client.py      Wazuh API client
│   │   ├── wazuh_mapper.py      Wazuh alert → AlertInput translator
│   │   ├── wazuh_tools.py       Wazuh-specific tools (optional)
│   │   ├── skills/
│   │   │   ├── skill.py         Skill registry, matcher, YAML parser
│   │   │   └── playbooks/       Five YAML playbooks (one per scenario class)
│   │   └── data/
│   │       ├── loader.py        Scenario / threat-intel cached loader
│   │       ├── threat_intel.json
│   │       └── scenarios/       Five JSON attack scenarios
│   ├── data/investigations.db   SQLite store of past investigations
│   ├── requirements.txt
│   └── render.yaml              Render deployment manifest
├── frontend/
│   ├── src/
│   │   ├── App.jsx              Top-level component + state
│   │   ├── main.jsx             React entry
│   │   ├── components/          AlertQueue, InvestigationPanel, ReasoningPanel,
│   │   │                        TierVerdict, TierNarrative, MitreMap,
│   │   │                        ScenarioGrid, PasteAlert, LivePanel,
│   │   │                        OnlineSearchPanel, SkillsManager, Layout
│   │   ├── api/sse.js           Fetch-based SSE client
│   │   ├── useTheme.js          Dark/light mode hook
│   │   └── index.css            Tailwind layer setup
│   ├── package.json
│   ├── vite.config.js           /api proxy to localhost:8000
│   └── vercel.json              SPA rewrites
├── wazuh/                       Optional live SIEM setup
├── docker-compose.wazuh.yml
└── README.md
```

## Appendix B — Example Investigation (abridged)

The following abridged trace shows the agent investigating Scenario 1 (Password Spray → Account Takeover). Output has been truncated for brevity.

```
[progress]    Iteration 1/15 — context ~3.1 k chars
[tool_call]   query_auth_logs(scenario_id="01_password_spray",
                              source_ip="185.220.101.47", event_type="all")
[observation] {"count": 15, "summary": {"failures": 12, "successes": 3, ...}}
[reasoning]   12 failed logins from a single external IP against 12 distinct
              usernames, followed by 2 successful logins for j.morrison —
              classic password-spray-into-takeover pattern.
[tool_call]   check_threat_intel(indicator="185.220.101.47")
[observation] {"is_malicious": true, "threat_actor": "APT-29",
               "techniques": ["T1110.003"], "confidence": 0.92}
[tool_call]   online_search(query='"185.220.101.47" abuseipdb')
[observation] [{"title": "AbuseIPDB record", "url": "...", "snippet": "..."}]
[tool_call]   get_user_context(username="j.morrison")
[tool_call]   query_network_logs(source_ip="185.220.101.47")
[observation] ... 4 records, including an RDP session to CORP-DC01 ...
[complete]    INVESTIGATION COMPLETE: An external IP (185.220.101.47) flagged
              by threat intel as APT-29 infrastructure executed a password
              spray against the corporate web server, compromised j.morrison
              (a Domain Admin) on the 12th attempt, and pivoted via RDP to
              CORP-DC01. Recommended action: reset credentials, kill sessions,
              and block 185.220.101.47 at the perimeter. External references:
              - AbuseIPDB record for 185.220.101.47 (URL)
```

## Appendix C — Reproducing the Project

```bash
# Backend
cd backend
python -m venv .venv
.venv\Scripts\activate            # PowerShell
pip install -r requirements.txt
copy .env.example .env            # add OPENROUTER_API_KEY
uvicorn app.main:app --reload     # http://localhost:8000

# Frontend (new terminal)
cd frontend
npm install
npm run dev                       # http://localhost:5173
```

Open `http://localhost:5173`, click any scenario card on the left, and watch the agent investigate live. The same flow works once the project is deployed to Render + Vercel.
