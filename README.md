# ai_guard

**Stop AI bots and automated hackers from draining your app's time and money.**

Instead of just blocking suspicious traffic with a generic `403` error page which signals to an attacker that an endpoint exists and prompts IP rotation or payload mutation `ai_guard` quietly traps automated scanners and AI agents in harmless, deterministic responses that waste *their* time, compute, concurrency and AI token budget, while real humans experience normal latency and never see the deception layer.

- **Zero CI billing risk.** No `.github/workflows` files exist in this repository. Formatting, linting, unit tests, and secret scans run locally on your own machine, eliminating runaway GitHub Actions loops or third-party runner exposure.
- **Instant containment.** Combines persistent per-IP SQLite WAL quarantine, fixed-window burst auto-isolation, canary tripwires, and an authenticated global kill-switch that severs upstream origin traffic immediately.
- **Zero vendor lock-in.** Compiles into a single standalone Rust (`axum` + `tokio` + bundled `rusqlite`) sidecar binary that sits in front of your application, reverse proxy, or tunnel.

## Why build this?

Solo developers are structurally outnumbered. Modern offensive automation does not stop at credential stuffing or signatured CVE sweeps: autonomous agents parse HTML comments and `robots.txt`, probe hidden administrative exports, chain multi-step API calls, and hammer expensive inference or database-backed routes until bills spike or connection pools exhaust.

Static IP blocklists degrade quickly against residential proxies and rotating egress pools. **Containment and cost asymmetry** change the economics:

1. **Tripwire-to-quarantine cutover:** When a client touches a decoy route or breaches the burst ceiling, `ai_guard` records the IP in SQLite (`shield.db`) with a TTL and hit counter, immediately removing that caller from the upstream forwarding path.
2. **Deterministic token-drain maze:** Quarantined clients receive plausible JSON pagination payloads (`pending_verification`, synthetic inventory bins, checksums, and rotating `next_cursor` paths) with `X-Robots-Tag: noindex, nofollow` and `X-Shield-state` headers—keeping automated crawlers occupied without querying your real database.
3. **Circuit-breaker lockdown:** During an active incident, credential leak, or uncharacterized exploit wave, a single authenticated request puts the entire sidecar into global lockdown (`503 Service Unavailable`), guaranteeing zero origin or database reachability until explicitly unlocked.

## Architecture & What It Does

```text
Internet / Tunnel / Reverse Proxy
              │
              ▼
   ┌─────────────────────┐
   │      ai_guard       │  (Rust / Axum sidecar)
   │  ├── /robots.txt    │  ──► Advertises decoy disallows
   │  ├── /_shield/*     │  ──► Status, lockdown, unlock (Bearer auth)
   │  ├── Canary router  │  ──► Instant SQLite quarantine + maze JSON
   │  ├── Burst limiter  │  ──► Auto-isolates high-rate callers
   │  └── Forward proxy  │  ──► Injects X-Shield-Token & X-Shield-Client-IP
   └──────────┬──────────┘
              │ (only when unlocked & non-quarantined)
              ▼
   Origin App / Private API ──► Database (off public internet)
```

### Plants invisible tripwires

Serves decoy routes (/.env, /.git/config, /admin/export, /api/v1/internal/audit, /backup.sql, /wp-login.php) and robots.txt disallows that legitimate browsers ignore while scrapers and LLM recon agents eagerly follow them.

### Quarantines & traps bots

Persists offending IPs in a SQLite WAL database (shield.db) with busy_timeout, TTL expiry, MAX(expires_at) extension on repeat hits, and automatic pruning of expired entries.

### Auto-isolates bursts

Tracks per-IP request counts in fixed time buckets (BURST_WINDOW_SECS). Crossing BURST_LIMIT immediately promotes the caller into quarantine and serves the maze instead of hitting the origin.

### Global kill-switch

Exposes constant-time Bearer-authenticated control routes (/_shield/status, /_shield/lockdown, /_shield/unlock) to sever or restore all upstream traffic on demand.

### Origin token guard

Attaches X-Shield-Token (from ORIGIN_SHARED_SECRET) and X-Shield-Client-IP on forwarded requests, and fails closed with 503 if origin wiring is incomplete.

## 3-Step Quickstart

### 1. Clone and configure

```Bash
git clone [https://github.com/FortressCodeAI/ai_guard.git](https://github.com/FortressCodeAI/ai_guard.git)
cd ai_guard
cp .env.example .env
Edit .env before starting the binary:

BIND_ADDR: Local interface/port for the sidecar (e.g., 127.0.0.1:8080).

ORIGIN_URL: Upstream application URL (e.g., http://127.0.0.1:9000).

ORIGIN_SHARED_SECRET: High-entropy secret verified by your reverse proxy or tunnel.

LOCKDOWN_ADMIN_TOKEN: High-entropy Bearer token for /_shield/* control endpoints.

SHIELD_DB_PATH: Path to the SQLite WAL database (e.g., ./shield.db).

QUARANTINE_TTL_SECS, BURST_WINDOW_SECS, BURST_LIMIT: Tuning knobs for containment duration and burst sensitivity.

TRUST_PROXY_HEADERS: Keep false unless a trusted reverse proxy or Cloudflare Tunnel strips and overwrites CF-Connecting-IP and X-Forwarded-For; otherwise untrusted clients can spoof headers to evade IP-based quarantine.
```

### 2. Build and run

```Bash
cargo build --release
./target/release/ai_guard

### 3. Verify status, lockdown, and unlock

```Bash
# Check lockdown state, active quarantine count, and origin configuration
curl -sS -H "Authorization: Bearer $LOCKDOWN_ADMIN_TOKEN" \
  [http://127.0.0.1:8080/_shield/status](http://127.0.0.1:8080/_shield/status)

# Instant global lockdown (blocks all origin traffic with 503)
curl -sS -X POST -H "Authorization: Bearer $LOCKDOWN_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason":"active_probe"}' \
  [http://127.0.0.1:8080/_shield/lockdown](http://127.0.0.1:8080/_shield/lockdown)

# Release global lockdown
curl -sS -X POST -H "Authorization: Bearer $LOCKDOWN_ADMIN_TOKEN" \
  [http://127.0.0.1:8080/_shield/unlock](http://127.0.0.1:8080/_shield/unlock)
```

## Origin Lockdown Requirement (Defense in Depth)

- An edge or sidecar shield cannot guarantee database safety if attackers can route around it. Treat ai_guard as one layer in a fail-closed perimeter:
- Never expose database ports publicly. Bind Postgres, MySQL, Redis, or embedded storage services to loopback or a private network interface only.
- Enforce X-Shield-Token at the origin/proxy. Configure Nginx, Caddy, Envoy, or your tunnel ingress to drop any request missing a matching X-Shield-Token header so direct-IP bypasses fail immediately.
- Pair with application-layer controls. Keep parameterized queries, least-privilege DB roles, short-lived sessions, and explicit RBAC intact—deception slows and isolates automation, while auth and isolation enforce correctness.

## Running Checks Locally (No GitHub Actions)

This repository intentionally omits hosted CI workflows to prevent runaway billing loops and third-party runner abuse. Run formatting checks, Clippy lints (with -D warnings), unit/integration tests, and secret scans locally before committing or tagging releases:

```Bash
# macOS / Linux
chmod +x scripts/check.sh && ./scripts/check.sh
PowerShell
# Windows (PowerShell)
.\scripts\check.ps1
```

## Who this is for

- Solo developers and indie hackers who want active containment without enterprise WAF subscriptions or CI overage bills.
- Self-hosted API and local-first builders who want deterministic SQLite quarantine and a single-command kill-switch.
- Engineers who prefer small, auditable binaries with structured JSON telemetry over sprawling middleware stacks.

## Support the project

- If ai_guard saves you from a noisy scrape, a runaway bill, or an incident drill, star the repository so other solo developers can discover it please.

Found a sharper decoy pattern, header edge case, or SQLite concurrency nuance?

- Open an issue or pull request.

## License

MIT — use it, fork it, audit it, and deploy it anywhere.
