# SOC-Explain

SOC-Explain is an alert triage assistant for security operations. You give it a
security alert, and it runs an investigation the way a junior analyst would,
then explains what it found in plain language. The point isn't just to spit out
a verdict, it's to show the reasoning so people can actually learn from it.

I built this as my graduation project. The idea came from watching how much SOC
work is pattern-matching that nobody ever explains to newer analysts. So every
result here comes in three layers: a short verdict for a manager who just needs
to know how bad it is, a step-by-step narrative for an analyst who wants to
understand the attack, and a MITRE ATT&CK breakdown for the engineer who cares
about the technique IDs.

## How it's put together

```
frontend/   React + Vite + Tailwind   (deploys to Vercel)
backend/    FastAPI + a custom agent   (deploys to Render)
wazuh/      optional live SIEM setup   (Docker, runs locally)
```

A few decisions worth calling out:

- The agent is a plain ReAct loop written by hand in `backend/app/agent.py`.
  No LangChain, no CrewAI. The model gets a list of tools, asks to call one, we
  run it and feed the result back, repeat until it's done. It's short enough to
  read in one sitting, which was kind of the point.
- The default model is `z-ai/glm-5` through OpenRouter, but you can switch
  models from the UI at runtime. There's also a direct Anthropic mode (more on
  that below).
- Agent reasoning streams to the browser over Server-Sent Events, so you watch
  the investigation happen instead of staring at a spinner.
- The sample alerts are just JSON files. No real SIEM is needed to try it out.

## Running it locally

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env           # then open .env and add your OpenRouter key

uvicorn app.main:app --reload  # http://localhost:8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev                    # http://localhost:5173
```

The dev server proxies `/api` to `localhost:8000`, so you don't need to set
anything for local work. For a deployed frontend, set `VITE_API_URL` to your
backend URL (copy `.env.example` to `.env.local` first).

## The sample scenarios

There are seven simulated attacks bundled with the app. Each one is a self
contained JSON file with fake auth, network, and endpoint logs for the agent to
dig through.

| Scenario | Techniques | Severity |
|---|---|---|
| Password spray to account takeover | T1110.003, T1078, T1021.001 | Critical |
| Lateral movement over RDP | T1021.001, T1570, T1059.001 | High |
| Data exfiltration via C2 | T1041, T1048, T1071.001 | High |
| Privilege escalation via scheduled task | T1053.005, T1548.002, T1547.001 | High |
| Phishing to malware execution | T1566.001, T1059.001, T1105 | Critical |
| Kerberoasting / DCSync | T1558.003, T1003.006 | Critical |
| Ransomware deployment | T1486, T1490, T1489 | Critical |

Adding a new one is just dropping another JSON file in
`backend/app/data/scenarios/`. No code changes.

## The three output tiers

- **Verdict** — three sentences in plain English, a severity, and a
  recommended action. Written for someone who doesn't live in a SOC.
- **Investigation narrative** — the attack reconstructed step by step, each
  step with its timestamp, the evidence behind it, and a short "why this
  matters" note.
- **MITRE ATT&CK map** — every finding tagged to a technique with a confidence
  score and the reasoning for the mapping.

## What the agent can do

The agent works through alerts with six tools. Five of them query the simulated
log data, and the last one reaches out to the web.

| Tool | What it's for |
|---|---|
| `query_auth_logs` | Login events. Catches brute force, spray, takeover. |
| `query_network_logs` | Connections. Catches C2, lateral movement, exfil. |
| `query_endpoint_logs` | Process/file/registry activity. Catches malware and persistence. |
| `check_threat_intel` | Looks up an IP, domain, or hash in a static intel set. |
| `get_user_context` | Pulls a user profile and behavioral baseline. |
| `online_search` | Live web lookup for CVEs, malware names, indicators, etc. |

## Online OSINT

There's an OSINT tab on every investigation that doesn't need any setup:

- One-click pivot links for any IP, domain, hash, CVE, or MITRE ID. It builds
  the right VirusTotal, AbuseIPDB, Shodan, GreyNoise, urlscan, NVD, ATT&CK and
  Atomic Red Team URLs for you. No API calls, so it always works.
- Web search with a fallback chain. The backend tries Brave, then Tavily, then
  Serper, then a couple of free DuckDuckGo endpoints, then Wikipedia, and uses
  whichever responds first. Set `BRAVE_SEARCH_API_KEY`, `TAVILY_API_KEY`, or
  `SERPER_API_KEY` to get better results; leave them blank to use the free
  providers.

## Direct Anthropic mode

The model selector has a few `anthropic:*` entries. Pick one and the
investigation goes straight to the Anthropic Messages API using
`ANTHROPIC_API_KEY` from `backend/.env`, with the same six tools and the same
three-tier output.

| Model id | Good for |
|---|---|
| `anthropic:claude-sonnet-4-6` | Default. Fast and reliable tool calls. |
| `anthropic:claude-haiku-4-5` | Cheapest. Fine for quick demos. |
| `anthropic:claude-opus-4-7` | Best quality, most expensive. |

To avoid a stuck loop quietly running up a bill, the backend keeps a running
USD total across all `anthropic:*` runs and stops once it hits a cap (default
$5.00, set with `ANTHROPIC_SPEND_CAP_USD`). When the cap is hit, new
investigations get a 429 and the UI says so. The total lives in
`backend/data/spend.json` and survives restarts. Reset it with
`POST /api/spend/reset`, the wallet badge in the header, or by deleting that
file.

One thing to be clear about: use a real API key from the Anthropic Console here.
Don't point this at a Claude Pro/Max subscription OAuth token, that's against
Anthropic's terms.

## Live mode with Wazuh (optional)

If you want to run it against real alerts instead of the bundled scenarios,
there's a Wazuh setup under `wazuh/`. It brings up a single-node Wazuh stack in
Docker and forwards alerts above a severity threshold into SOC-Explain's live
queue. The credentials in those config files are the standard Wazuh demo
defaults for a local stack, change them before exposing anything to a network.
See `wazuh/AGENT_SETUP.md` to get started.

## Deploying

**Backend (Render):** create a Web Service pointed at the repo, it picks up
`backend/render.yaml` on its own. Set `OPENROUTER_API_KEY` and `CORS_ORIGINS`
(your frontend URL) in the environment settings.

**Frontend (Vercel):** import the project, set `VITE_API_URL` to your Render
backend URL (something like `https://socexplain-backend.onrender.com/api`), and
deploy.

## Environment variables

### Backend

| Variable | Required | Default | Notes |
|---|---|---|---|
| `OPENROUTER_API_KEY` | yes | — | Your OpenRouter key |
| `ANTHROPIC_API_KEY` | only for `anthropic:*` models | — | From the Anthropic Console |
| `ANTHROPIC_SPEND_CAP_USD` | no | `5.0` | Hard ceiling on Anthropic spend |
| `SOCEXPLAIN_MODEL` | no | `z-ai/glm-5` | Default OpenRouter model |
| `CORS_ORIGINS` | no | — | Extra allowed origins, comma separated |
| `OPENROUTER_REFERER` | no | `https://socexplain.app` | Referer header for OpenRouter |
| `BRAVE_SEARCH_API_KEY` | no | — | Upgrades web search quality |
| `TAVILY_API_KEY` | no | — | Upgrades web search quality |
| `SERPER_API_KEY` | no | — | Upgrades web search quality |

### Frontend

| Variable | Required | Default | Notes |
|---|---|---|---|
| `VITE_API_URL` | no | `/api` (proxied) | Backend URL in production |

## License

MIT. See [LICENSE](LICENSE).
