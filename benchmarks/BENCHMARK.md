# Benchmark: AuthZ-Scope vs OWASP ZAP

Both tools were run against the **same target** — the deliberately vulnerable
[VAmPI](https://github.com/erev0s/VAmPI) API in its *vulnerable* mode
(`http://localhost:5000`). ZAP was given VAmPI's full OpenAPI specification, so it
could reach and scan every endpoint (not just the spec URL).

## Results

| Metric | OWASP ZAP (API scan) | AuthZ-Scope |
| --- | --- | --- |
| Endpoints reached | all (via OpenAPI import) | all access-control checks |
| Active-scan rules run | 117 (passed) | — |
| Critical findings (FAIL) | 0 | **2 confirmed** |
| Warnings | 3 (HTTP header issues) | — |
| **BOLA** (object-level authz) | **not detected** | **CONFIRMED** (CVSS 6.5 + 8.1) |
| **BFLA** (function-level authz) | **not detected** | correctly BLOCKED (secure) |
| False positives | n/a | 0 (effect-verified) |

### What ZAP reported
ZAP ran 117 active-scan rules (SQL injection, XSS, SSTI, XXE, command injection, …)
and reported **three warnings, all generic HTTP-header issues**:

- X-Content-Type-Options header missing
- Server leaks version information via the `Server` header
- Cross-Origin-Resource-Policy header missing or invalid

It reported **zero access-control vulnerabilities** — including the password-takeover
bug that lets any authenticated user change another user's password.

### What AuthZ-Scope reported
Against the same target, AuthZ-Scope confirmed, each with replayed evidence:

- **BOLA (read)** on `GET /books/v1/{book_title}` — another user reads the owner's object (CVSS 6.5)
- **BOLA (write)** on `PUT /users/v1/{username}/password` — another user changes the owner's password (CVSS 8.1)
- **BFLA** on `DELETE /users/v1/{username}` — correctly reported as BLOCKED (admin-only; secure)
- `PUT /users/v1/{username}/email` — correctly reported as NOT_A_FINDING: the status was a success
  (`204`), but the victim's data was unchanged — a false positive a status-only scanner would raise.

## Why the difference

ZAP — like most general-purpose DAST scanners — tests one request at a time as a
single user. It has no concept of *object ownership* or *user roles*, so a `200 OK`
when user B reads user A's object looks perfectly normal to it. The vulnerability is
in the application's business logic, not in a payload it can fuzz.

AuthZ-Scope is purpose-built for exactly this. It:

1. replays every request as **multiple identities** (owner, another user, admin, anonymous) and compares the results; and
2. for write operations, **verifies the effect on the victim** instead of trusting the status code.

That is the class of bug — Broken Object / Function Level Authorization, **OWASP API
Security Top 10 #1 and #5** — that generic scanners structurally miss.

This is not a knock on ZAP, which is excellent for injection, header and
configuration issues. It is a demonstration of why access-control testing needs a
dedicated, authorization-aware tool.

## Reproduce

**ZAP** (same Docker network as the VAmPI lab, using the patched spec that carries a `servers` URL):

```
docker run --rm --network authz-scope_default -v "$PWD/benchmarks:/zap/wrk:rw" \
  zaproxy/zap-stable zap-api-scan.py -t /zap/wrk/vampi-spec.json -f openapi -r zap-report.html
```

**AuthZ-Scope:**

```
python -m authz_scope.cli scan --target http://localhost:5000 --explain
```

The full ZAP HTML report is saved as `benchmarks/zap-report.html`.
