# AI-Powered AuthZ-Scope

AI-assisted API security scanner that finds broken access control (BOLA/IDOR and BFLA) and proves every finding with replayed evidence.

**Status:** in development (Day 1 of 7: lab setup and manual testing)

## Why


Broken Object Level Authorization (BOLA) is #1 in the OWASP API Security Top 10 (2023). Most scanners test one request at a time, so they miss it: finding BOLA needs two users and a comparison of what each one can reach.

## Why AI-assisted

AI is reshaping security work, so this tool is built to use AI where it genuinely
helps — and to distrust it where it cannot be relied on.

**What the AI does (suggests):**
- Reads the OpenAPI spec and flags which parameters look like object IDs, who owns
  what, and which routes are admin-only.
- Writes a plain-language explanation, a CVSS vector and a suggested fix for each
  confirmed finding.

**What the AI does NOT do (the engine decides):**
- The AI never reports a finding on its own. Every finding is proven by a
  deterministic engine that replays the request as different users and compares
  the responses.
- During testing, a local model confidently gave a *wrong* definition of BOLA.
  That is exactly why the engine — not the model — makes the final call.

**AI suggests, the engine proves.** Every finding ships with the request and
response that back it up.

> Status: the deterministic engine and the "engine decides" guardrail are in place
The local-LLM planner and triage are now shipped in v0.2 — every verdict comes from the engine; the AI only explains.

## How it will work


Running against the vulnerable VAmPI (confirmed) and the secure build (blocked):

![AuthZ-Scope finding BOLA](docs/screenshots/v0.1-scan.png)
1. Read the target's OpenAPI spec.
2. A local LLM (Ollama) plans tests: which parameters are object IDs, who owns what, which routes are admin-only.
3. The engine replays each request as the owner, another user, an admin and no token.
4. A finding is reported only when the evidence proves it. The AI suggests; the engine decides.

**AI triage in action** — the local model (qwen2.5-coder) writes the explanation, impact, and fix, while the engine sets every verdict and the CVSS score comes from a library, not the LLM:

![AI triage output](docs/screenshots/v0.2-ai-triage.png)
## Reporting & REST API (v0.3)

**HTML report** — `--report` writes a self-contained, print-to-PDF report: an
executive summary, severity breakdown, and every confirmed finding with its CVSS
score, OWASP/CWE mapping, replayed evidence, and an AI-written explanation and fix.

    python -m authz_scope.cli scan --target http://localhost:5000 --explain --report report.html

![HTML report](docs/screenshots/v0.3-report.png)

**REST API** — run the scanner as a FastAPI service with interactive docs:

    uvicorn authz_scope.api:app --reload   # http://127.0.0.1:8000/docs

`POST /scan` returns findings as JSON (verdict, evidence, AI triage); `POST /report`
returns the HTML. The scope allow-list is enforced on every request, so the API can
only scan authorized hosts.

![REST API docs](docs/screenshots/v0.3-api-docs.png)


## Web dashboard (v0.4)

A visual dashboard is served by the API at `/` — run a scan from the browser, see a
verdict chart and severity summary, and expand any finding for its evidence and
AI-written explanation. One FastAPI service serves all three: the dashboard (`/`),
the JSON API (`/scan`), and interactive docs (`/docs`).

![Dashboard](docs/screenshots/v0.4-dashboard.png)

## Lab setup (Day 1)

Requirements: Docker Desktop.

```bash
docker compose up -d
```

| Target | URL | Mode |
| --- | --- | --- |
| VAmPI | http://localhost:5000/ui/ | vulnerable |
| VAmPI | http://localhost:5001/ui/ | secure |

Both containers listen on `127.0.0.1` only, so they are not reachable from your network.

## Roadmap

- [ ] v0.1: CLI engine finds BOLA on VAmPI
- [ ] v0.2: AI planner and triage with a local LLM
- [ ] v0.3: HTML report, API and dashboard
- [ ] v1.0: benchmark against OWASP ZAP

## Disclaimer

For authorized security testing only. See [DISCLAIMER.md](DISCLAIMER.md).

## License

MIT


## Benchmark vs OWASP ZAP

Run against the same vulnerable VAmPI target, OWASP ZAP (117 active-scan rules)
reported only 3 generic HTTP-header warnings and **zero access-control
vulnerabilities**. AuthZ-Scope confirmed two BOLA findings on the same target —
including a password takeover (CVSS 8.1) — with replayed evidence and no false positives.

| | OWASP ZAP | AuthZ-Scope |
| --- | --- | --- |
| BOLA / BFLA detected | none | **2 confirmed** |
| Critical findings | 0 | 2 (CVSS 6.5, 8.1) |
| False positives | n/a | 0 |

Generic DAST scanners test one request as one user, so they structurally miss broken
object/function-level authorization (OWASP API #1 and #5). See
[benchmarks/BENCHMARK.md](benchmarks/BENCHMARK.md) for the full comparison.
