<div align="center">

  <img src="https://raw.githubusercontent.com/tandpfun/skill-icons/main/icons/Python-Dark.svg" width="30" />
  <img src="https://raw.githubusercontent.com/tandpfun/skill-icons/main/icons/React-Dark.svg" width="30" />
  <img src="https://raw.githubusercontent.com/tandpfun/skill-icons/main/icons/Redis-Dark.svg" width="30" />

  <h1>Oculus</h1>
  <p><b>Self-Hosted Real-Time Bot Defense System</b></p>
  <p>Score every request through a multi-signal behavioural engine, issue proof-of-work challenges, and enforce IP policy, entirely on your own infrastructure.</p>

</div>

---

## ✨ Overview

**Oculus** is a self-hosted, real-time bot-detection platform built on FastAPI, React, and Redis. Every incoming request is scored by a behavioural analysis engine. High-risk requests receive a proof-of-work challenge; persistent abusers are blocked via IP/CIDR policy rules.

Because Oculus runs entirely on your own infrastructure, your traffic data never leaves your servers, ensuring complete privacy and control.

```
┌--------------------┐     payload     ┌--------------------------┐
│  Your Web App /    │ --------------► │  Backend  (FastAPI)      │
│  SDK (oculus.js)   │                 │  • Behavioural engine    │
└--------------------┘                 │  • Challenge / PoW       │
        ▲                              │  • Policy enforcement    │
        │ challenge                    │  • SQLite + Redis        │
        └------------------------------┤                          │
                                       └----------┬---------------┘
                                                  │
                                       ┌----------▼---------------┐
                                       │  Dashboard  (React+Vite) │
                                       │  7-tab admin UI          │
                                       └--------------------------┘
```

---

## 🚀 Key Features

### 🧠 Behavioural Scoring Engine
* **Multi-Signal Analysis:** Scores each request across dozens of behavioral signals using a NumPy-powered logic core (`logic.py`), catching bots that simple rate-limiting would miss.
* **Proof-of-Work Challenges:** High-risk requests receive an HMAC-signed PoW challenge, forcing abusive clients to pay a computational cost before proceeding.
* **IP/CIDR Policy Enforcement:** Block individual IPs or entire subnets via REST-managed policies, with changes applying in real time.

### 🔒 Anti-Replay & Nonce System
* **Telemetry Nonces:** Every SDK session is anchored to a server-issued nonce, preventing replay attacks from recorded payloads.
* **Configurable Enforcement:** Toggle `TELEMETRY_NONCE_REQUIRED` to require fresh nonces on every verify request, or relax it for development.
* **Redis-Backed State:** Challenges, nonces, and reputation scores are stored in Redis for sub-millisecond lookups and TTL-based expiry.

### 📊 7-Tab Admin Dashboard
* **Live Statistics:** Aggregated request stats, top offending IPs by volume, and a one-click CSV export, all polled in real time.
* **Audit Log:** Browse recent security events with full context via the `/v1/audit/recent` endpoint.
* **Security Posture Report:** A high-level snapshot of your system's current risk exposure at `/v1/security/posture`.
* **Key Management:** Create, scope, and revoke admin API keys directly from the UI without touching environment variables.

### 🛠️ Zero-Friction SDK
* **One-Line Drop-In:** Include `oculus.js` and call `Oculus.getPayloadAsync()`; the SDK handles event listeners, nonce refresh, and Base64 encoding automatically.
* **Async-First API:** Non-blocking payload generation keeps your UI thread free during telemetry collection.
* **UMD Bundle:** Works with any stack: plain HTML, React, Vue, or server-side-rendered pages.

### 💾 Flexible Data Layer
* **SQLite by Default:** Zero-configuration persistence out of the box, ideal for small deployments and local development.
* **Drop-in DB Swap:** Point `DATABASE_URL` at any SQLAlchemy-compatible database (PostgreSQL, MySQL) for production scale.
* **Auto Log Purge:** Request logs older than `LOG_RETENTION_DAYS` are pruned automatically, keeping storage usage predictable.

---

## 🛠️ Installation & Usage

### ⚡ Quick Start (Docker Compose)

The fastest way to run the full stack (backend, dashboard, and test bed) with a single command:

```bash
git clone <repo>
cd Oculus
docker compose up --build
```

| Service | URL | Description |
|---|---|---|
| Dashboard | http://localhost:5173 | Admin control plane |
| Backend API | http://localhost:8000 | FastAPI bot-defense engine |
| Test Bed | http://localhost:8080 | Manual + simulated submit tool |

> **Security note:** Change all `oculus-local-signing-secret-change-this` values in `docker-compose.yml` before any production use.

### 🔧 Local Development (without Docker)

**Backend**
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

**Frontend**
```bash
cd frontend
cp .env.example .env   # edit keys if needed
npm install
npm run dev
```

The Vite dev server proxies `/api/*` → `http://localhost:8000` automatically.

**Test Bed**

Open `test_bed/index.html` directly in a browser while the backend is running, **or** use `docker compose up test_bed` for the nginx-proxied version.

---

## 🔌 SDK Integration

```html
<script src="oculus.js"></script>
<script>
  // Oculus auto-initialises on DOMContentLoaded.

  // On form submit, get the encoded payload and POST to your backend:
  const payload = await Oculus.getPayloadAsync();
  const resp = await fetch("/v1/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ payload }),
  });
  const result = await resp.json();

  if (result.challenge_required) {
    // Solve the included proof-of-work challenge, then re-submit
  }
</script>
```

### SDK Public API

| Method | Returns | Description |
|---|---|---|
| `Oculus.init()` | void | Starts event listeners (called automatically) |
| `Oculus.getPayload(extra?)` | string | Synchronous Base64 payload |
| `Oculus.getPayloadAsync(extra?)` | Promise\<string\> | Waits for a fresh telemetry nonce |
| `Oculus.reset()` | void | Clears buffers and fetches a new nonce |
| `Oculus.refreshTelemetryNonce()` | Promise\<bool\> | Forces a nonce refresh |
| `Oculus.getVersion()` | string | Returns `"2.0"` |

---

## 🔑 API Authentication

Admin endpoints require an `x-api-key` header scoped to one of two permission levels:

| Scope | Access Level |
|---|---|
| `read_stats` | Dashboard read-only (stats, top IPs, export) |
| `manage_policy` | Full management (keys, policies, audit, posture) |

Default dev keys (configured via the `ADMIN_API_KEYS` environment variable):

| Key | Scope |
|---|---|
| `oculus-dashboard-read-key` | `read_stats` |
| `oculus-ops-manage-key` | `read_stats`, `manage_policy` |

### Key Endpoints

| Endpoint | Auth | Description |
|---|---|---|
| `POST /v1/verify` | None | Submit behavioural payload for scoring |
| `POST /v1/challenge/verify` | None | Verify a solved PoW challenge |
| `GET /v1/telemetry/nonce` | None | Fetch an anti-replay nonce for the SDK |
| `GET /v1/stats` | `read_stats` | Aggregated dashboard statistics |
| `GET /v1/stats/top-ips` | `read_stats` | Top IPs by request volume |
| `GET /v1/stats/export` | `read_stats` | Recent logs as CSV download |
| `GET /v1/health` | None | DB + Redis liveness check |
| `GET /v1/audit/recent` | `manage_policy` | Recent security audit events |
| `GET /v1/security/posture` | `manage_policy` | Security posture report |
| `GET/POST /v1/security/policies` | `manage_policy` | IP/UA block policies |
| `GET/POST /v1/admin/keys` | `manage_policy` | Admin key management |

---

## 🧠 Under the Hood (Architecture)

The codebase is cleanly separated into purpose-built modules:

* `logic.py`: The behavioural scoring engine. Uses NumPy to evaluate multi-signal payloads and produce a normalized risk score for every request.
* `main.py`: The FastAPI application. Houses all endpoints, middleware (CORS, auth), and the challenge issuance flow.
* `models.py`: SQLAlchemy ORM models with built-in schema migration; the database evolves automatically on startup.
* `state_store.py`: Manages all ephemeral Redis state: active challenges, telemetry nonces, and per-IP reputation scores with TTL expiry.
* `oculus.js`: The browser SDK. A self-contained UMD bundle that collects telemetry, manages nonce lifecycle, and serializes the payload, with zero dependencies.
* `App.jsx`: The 7-tab React dashboard shell. Polls the backend at a configurable interval and distributes live data to each panel component.

```
backend/
  main.py          - FastAPI app, all endpoints, middleware
  logic.py         - Behavioural scoring engine (NumPy)
  models.py        - SQLAlchemy ORM models + schema migration
  state_store.py   - Redis state (challenges, nonces, reputation)

frontend/
  src/App.jsx      - 7-tab dashboard shell + data polling
  src/components/  - Per-panel React components

sdk/
  oculus.js        - Browser SDK (vanilla JS, UMD)

test_bed/
  index.html       - Manual + simulated-bot test harness
  nginx.conf       - Reverse-proxy config for Docker service
```

---

## ⚙️ Environment Variables (Backend)

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./data/oculus.db` | SQLAlchemy DB URL |
| `REDIS_URL` | `redis://redis:6379/0` | Redis connection |
| `CHALLENGE_SIGNING_SECRET` | *(dev default)* | HMAC secret for PoW tokens |
| `ADMIN_API_KEYS` | *(dev defaults)* | Pipe/semicolon-delimited key definitions |
| `CORS_ALLOW_ORIGINS` | `http://localhost:5173,...` | Comma-separated allowed origins |
| `LOG_RETENTION_DAYS` | `30` | Auto-purge request logs older than N days |
| `TELEMETRY_NONCE_REQUIRED` | `true` | Reject verify requests without a valid nonce |

---

## 📜 License

This project is open-source and available under the **MIT License**. Feel free to fork, modify, and integrate the engine into your own infrastructure.
