# AI-Powered AuthZ-Scope

AI-assisted API security scanner that finds broken access control (BOLA/IDOR and BFLA) and proves every finding with replayed evidence.

**Status:** in development (Day 1 of 7: lab setup and manual testing)

## Why

Broken Object Level Authorization (BOLA) is #1 in the OWASP API Security Top 10 (2023). Most scanners test one request at a time, so they miss it: finding BOLA needs two users and a comparison of what each one can reach.

## How it will work


Running against the vulnerable VAmPI (confirmed) and the secure build (blocked):

![AuthZ-Scope finding BOLA](docs/screenshots/v0.1-scan.png)
1. Read the target's OpenAPI spec.
2. A local LLM (Ollama) plans tests: which parameters are object IDs, who owns what, which routes are admin-only.
3. The engine replays each request as the owner, another user, an admin and no token.
4. A finding is reported only when the evidence proves it. The AI suggests; the engine decides.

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
