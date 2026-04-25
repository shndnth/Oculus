# Oculus API Endpoints

Base URL: `http://localhost:8000` (or your deployed host)

## Authentication

Authenticated endpoints require:
```
x-api-key: <your-admin-api-key>
```

Two scopes are used:

| Scope | Description |
|---|---|
| `read_stats` | Read-only access to stats, logs, top IPs, and CSV exports |
| `manage_policy` | Full management: keys, policies, audit events, posture, retention |

---

## Public Endpoints (no auth required)

### `GET /v1/health`
System liveness check.
- **Rate limit:** 120 req/min per IP
- **Response:**
```json
{
  "status": "ok",
  "db": "ok",
  "redis": "ok",
  "redis_latency_ms": 0.42,
  "uptime_seconds": 3612
}
```
> `status` is `"ok"` or `"degraded"`.

---

### `POST /v1/verify`
Submit a behavioural payload for bot-scoring.
- **Rate limit:** 150 req/min per IP, 75 req/min per fingerprint
- **Request body:**
```json
{
  "payload": "<base64-encoded JSON from SDK>",
  "challenge_id": "optional - include when re-submitting after challenge",
  "challenge_nonce": 12345,
  "challenge_token": "optional - from challenge descriptor"
}
```
- **Response:**
```json
{
  "score": 0.92,
  "is_bot": false,
  "reason": "normal_interaction",
  "confidence": 0.78,
  "risk_tier": "low",
  "recommended_action": "allow",
  "decision": "allow",
  "reputation_penalty": 0.0,
  "challenge_required": false,
  "challenge": null,
  "signals": []
}
```
> `score` is 0–1 where **1 = definitely human**, **0 = definitely bot**.  
> `decision` is `allow | challenge | block`.  
> When `challenge_required: true`, `challenge` contains a PoW descriptor the client must solve.

---

### `POST /v1/challenge/verify`
Verify a solved proof-of-work challenge.
- **Rate limit:** 90 req/min per IP, 45 req/min per fingerprint
- **Request body:**
```json
{
  "challenge_id": "chal_...",
  "nonce": 12345,
  "challenge_token": "..."
}
```
- **Response:**
```json
{
  "verified": true,
  "status": "solved",
  "message": "Challenge solved",
  "challenge_id": "chal_..."
}
```

---

### `GET /v1/telemetry/nonce`
Fetch an anti-replay nonce for the SDK.
- **Rate limit:** 120 req/min per IP
- **Response:**
```json
{
  "nonce_id": "...",
  "nonce_token": "...",
  "expires_at": "2026-03-11T18:00:00Z",
  "ttl_seconds": 120
}
```

---

## Stats & Reporting (`read_stats`)

### `GET /v1/dashboard/sync`
Consolidated API endpoint for the Oculus dashboard that returns health, stats, top IPs, audit blocks, posture, security policies, and key inventory in a single pass.
- **Rate limit:** Uses `read_stats` or `manage_policy` rate limits respectively.
- **Query params:** `window_minutes` (default 60), `top_ips_limit` (default 15), `audit_limit` (default 50)
- **Response:** `DashboardSyncResponse` where standard properties are nested objects (like `stats`, `health`, etc) or lists. Protected properties (`audit`, `posture`, `policies`, `keys`) are only returned if the token has the `manage_policy` scope.

---

### `GET /v1/stats`
Aggregated dashboard statistics for the past 30 minutes.
- **Rate limit:** 60 req/min per IP
- **Query params:** `window_minutes` (default: 30)
- **Response:** `StatsResponse` - includes `total_requests`, `blocked_count`, `avg_threat_score`, `avg_confidence`, `recent_logs[]`, `timeseries[]`, `reason_breakdown[]`, `risk_bands`, `policy_counts`, `challenge_stats`

---

### `GET /v1/stats/top-ips`
Top IPs by request volume in a given time window.
- **Rate limit:** 30 req/min per IP
- **Query params:** `limit` (1–50, default 10), `window_minutes` (1–1440, default 60)
- **Response:**
```json
{
  "window_minutes": 60,
  "top_ips": [
    {
      "ip": "1.2.3.4",
      "requests": 142,
      "blocks": 89,
      "block_rate_pct": 62.7,
      "avg_score": 0.21,
      "risk_tier": "critical"
    }
  ]
}
```

---

### `GET /v1/stats/export`
Export recent request logs as a CSV file download.
- **Rate limit:** 10 req/min per IP
- **Query params:** `limit` (1–1000, default 500), `window_minutes` (1–43200, default 1440)
- **Response:** `text/csv` attachment - `oculus-logs-export.csv`
- **CSV columns:** `id, ip, score, is_bot, reason, confidence, risk_tier, action, policy_decision, challenge_outcome, reputation_penalty, session_id, fingerprint_hash, created_at`

---

## Audit & Posture (`manage_policy`)

### `GET /v1/audit/recent`
Recent security audit events (key rotations, blocks, challenge failures, etc.).
- **Rate limit:** 30 req/min per IP
- **Query params:** `limit` (default 50)
- **Response:** `AuditResponse` with `events[]`

---

### `GET /v1/security/posture`
Full security posture report.
- **Rate limit:** 30 req/min per IP
- **Response:** `SecurityPostureResponse` - includes secret hardening status, key rotation due flags, active policy count, retention settings, warnings list

---

## Security Policies (`manage_policy`)

### `GET /v1/security/policies`
List all security policies.
- **Rate limit:** 30 req/min per IP
- **Query params:** `status` (active|disabled|all), `policy_type`, `limit`, `offset`

### `POST /v1/security/policies`
Create a new policy.
- **Request body:**
```json
{
  "policy_type": "ip_cidr",
  "value": "1.2.3.4/32",
  "action": "block",
  "status": "active",
  "description": "Blocked from dashboard",
  "expires_at": null
}
```
> `policy_type`: `ip_cidr` | `ua_pattern`  
> `action`: `allow` | `block` | `simulate`

### `PATCH /v1/security/policies/{id}`
Update a policy's action, status, description, or expiry.

### `DELETE /v1/security/policies/{id}`
Delete a policy.

### `POST /v1/security/policies/bulk-update`
Bulk update action/status for multiple policies.

---

## Admin Key Management (`manage_policy`)

### `GET /v1/admin/keys`
List all admin API keys with metadata.
- **Rate limit:** 30 req/min per IP

### `POST /v1/admin/keys`
Create a new admin key.
- **Request body:** `key_id`, `scopes[]`, `status`, `description`, `not_before`, `not_after`, `secret` (optional)
- **Response:** key metadata + one-time `secret` - **store the secret immediately, it cannot be retrieved again**

### `GET /v1/admin/keys/{key_id}`
Get metadata for a specific key.

### `PATCH /v1/admin/keys/{key_id}`
Update key `status`, `scopes`, `description`, `not_before`, or `not_after`.

### `DELETE /v1/admin/keys/{key_id}`
Delete a key permanently.

### `POST /v1/admin/keys/{key_id}/rotate`
Rotate a key - creates a new key, retires the old one after an overlap window.
- **Request body:** `new_key_id` (optional), `overlap_seconds` (default: 900), `new_not_after`, `retire_old_immediately`, `description`
- **Response:** old key metadata, new key metadata, new `secret`, and `cutover_at` timestamp

---

## Preset Bundle Signing (`manage_policy`)

### `POST /v1/security/presets/sign`
Sign a preset bundle with the current HMAC key.

### `POST /v1/security/presets/verify`
Verify a signed preset bundle.

### `GET /v1/security/presets/keys`
Get the current preset signing key state (fingerprint, rotation status).

### `POST /v1/security/presets/keys/rotate`
Rotate the preset signing key.

---

## Log Retention (`manage_policy`)

### `GET /v1/security/retention`
Current log retention configuration and last-purge stats.

### `PATCH /v1/security/retention`
Update `retention_days` or `purge_interval_minutes`.

### `POST /v1/security/retention/purge`
Trigger an immediate log purge.

---

## HMAC Verification

Challenge tokens and telemetry nonces use HMAC-SHA256 with the `CHALLENGE_SIGNING_SECRET` / `TELEMETRY_NONCE_SIGNING_SECRET` environment variables. These must be set to strong random values (≥32 bytes) in production.
