# ai_guard

**Stop AI bots and automated hackers from draining your app's time and money.**

Instead of just blocking suspicious traffic with a generic error page, `ai_guard` quietly traps automated attackers in harmless fake responses that waste *their* time, compute, and AI token budget—while real humans never even notice it's there.

- **Zero CI billing risk.** No `.github/workflows` files—all checks run locally on your machine.
- **Instant containment.** Per-IP SQLite quarantine, burst auto-isolation, and a global kill-switch that severs origin traffic immediately.
- **Zero vendor lock-in.** Runs as a standalone Rust sidecar in front of your app or tunnel.

## Why build this?

If you're a solo developer, you're already outnumbered. Automated AI scanners don't just probe for passwords anymore—they read your source code, follow hidden links, and hit expensive API routes until your bill spikes or your server stalls.

Blocking an IP once rarely stops them. When a bot hits a tripwire in `ai_guard`, it gets quarantined in SQLite and served a deterministic JSON maze while upstream requests are cut off. If an active breach hits, you can flip the global lockdown switch in one call.

## What it does

1. **Plants invisible tripwires.** Exposes decoy routes (`/.env`, `/.git/config`, `/admin/export`, `/api/v1/internal/audit`, `/backup.sql`, `/wp-login.php`) and `robots.txt` disallows that real users ignore.
2. **Quarantines & traps bots.** Flags offenders in a local SQLite WAL store (`shield.db`) with TTL expiry and serves plausible maze pages instead of leaking origin behavior.
3. **Auto-isolates bursts.** Trips quarantine when a single client exceeds `BURST_LIMIT` within `BURST_WINDOW_SECS`.
4. **Global kill-switch.** Lets you lock down or unlock all origin traffic via authenticated `/_shield/*` endpoints.
5. **Origin token guard.** Forwards `X-Shield-Token` and `X-Shield-Client-IP` so your reverse proxy can reject direct-IP bypasses.

## 3-Step Quickstart

### 1. Clone and configure

```bash
git clone [https://github.com/FortressCodeAI/ai_guard.git](https://github.com/FortressCodeAI/ai_guard.git)
cd ai_guard
cp .env.example .env
Edit .env to set ORIGIN_URL, a random ORIGIN_SHARED_SECRET, and LOCKDOWN_ADMIN_TOKEN. Keep TRUST_PROXY_HEADERS=false unless a trusted reverse proxy or Cloudflare Tunnel strips/overwrites forwarding headers.

2. Build and run
Bash
cargo build --release
./target/release/ai_guard
3. Verify status, lockdown, and unlock
Bash
# Check quarantine count and lockdown state
curl -sS -H "Authorization: Bearer $LOCKDOWN_ADMIN_TOKEN" \
  [http://127.0.0.1:8080/_shield/status](http://127.0.0.1:8080/_shield/status)

# Instant global lockdown (blocks all origin traffic with 503)
curl -sS -X POST -H "Authorization: Bearer $LOCKDOWN_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason":"active_probe"}' \
  [http://127.0.0.1:8080/_shield/lockdown](http://127.0.0.1:8080/_shield/lockdown)

# Release lockdown
curl -sS -X POST -H "Authorization: Bearer $LOCKDOWN_ADMIN_TOKEN" \
  [http://127.0.0.1:8080/_shield/unlock](http://127.0.0.1:8080/_shield/unlock)
Origin Lockdown Requirement
ai_guard only protects your database and app if attackers cannot bypass it. Keep database ports off the public internet, and configure your reverse proxy or tunnel to reject any upstream request where X-Shield-Token does not match ORIGIN_SHARED_SECRET.

Running Checks Locally (No GitHub Actions)
This repo intentionally avoids hosted CI workflows to prevent runaway billing loops. Run formatting, Clippy, tests, and secret scans locally:

Bash
# macOS / Linux
chmod +x scripts/check.sh && ./scripts/check.sh
PowerShell
# Windows (PowerShell)
.\scripts\check.ps1
Who this is for
Solo devs and indie hackers who don't want enterprise WAF bills or CI overages.

Builders running self-hosted APIs or local-first backends who want fast containment.

Anyone who wants a single Rust binary with SQLite persistence instead of sprawling infra.

Support the project
If this saved you from a headache, give the repo a star so other solo devs can find it. Found a better decoy pattern or edge case? Open an issue or PR.

License
MIT — use it, fork it, and deploy it anywhere.# ai_guard
