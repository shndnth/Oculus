import { useCallback, useEffect, useMemo, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";
const ADMIN_MANAGE_API_KEY = import.meta.env.VITE_ADMIN_MANAGE_API_KEY || "";

function token(value, fallback = "-") {
  if (!value) return fallback;
  return String(value).replaceAll("_", " ");
}

function statusClass(ok) {
  if (ok) {
    return "text-emerald-200 bg-emerald-900/20 border-emerald-500/30";
  }
  return "text-red-200 bg-red-950/30 border-red-500/30";
}

async function parseError(response, fallback) {
  try {
    const body = await response.json();
    if (typeof body?.detail === "string" && body.detail.trim()) {
      return body.detail;
    }
  } catch {
    return fallback;
  }
  return fallback;
}

function formatTimestamp(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toISOString().replace("T", " ").replace(".000Z", "Z");
}

export default function SecurityPosturePanel({ externalData }) {
  const manageKey = ADMIN_MANAGE_API_KEY || ADMIN_API_KEY;
  const [posture, setPosture] = useState(externalData || null);
  const [purgeBusy, setPurgeBusy] = useState(false);
  const [purgeError, setPurgeError] = useState("");
  const [purgeInfo, setPurgeInfo] = useState("");

  useEffect(() => {
    setPosture(externalData || null);
  }, [externalData]);



  const handlePurge = useCallback(async () => {
    if (!manageKey) {
      setPurgeError("Manage-scope API key is required to purge retained logs.");
      return;
    }

    setPurgeBusy(true);
    setPurgeError("");
    setPurgeInfo("");

    try {
      const response = await fetch(`${API_BASE}/v1/security/retention/purge`, {
        method: "POST",
        headers: { "x-api-key": manageKey },
      });
      if (!response.ok) {
        throw new Error(await parseError(response, `Log purge failed with HTTP ${response.status}`));
      }

      const body = await response.json();
      setPosture((prev) => ({
        ...(prev || {}),
        log_retention_days: body?.retention_days,
        log_purge_interval_minutes: body?.purge_interval_minutes,
        log_retention_enabled: body?.retention_enabled,
        log_last_purge_at: body?.last_purged_at,
        log_last_purge_count: body?.last_purged_count,
      }));
      setPurgeInfo(`Purged ${Number(body?.last_purged_count || 0)} log entries.`);
    } catch (err) {
      setPurgeError(String(err));
    } finally {
      setPurgeBusy(false);
    }
  }, [manageKey]);

  const warnings = useMemo(() => {
    if (!Array.isArray(posture?.warnings)) return [];
    return posture.warnings;
  }, [posture]);

  const hardeningChecks = useMemo(
    () => [
      {
        name: "Challenge Secret",
        ok: Boolean(posture?.challenge_secret_hardened),
      },
      {
        name: "Admin Hash Secret",
        ok: Boolean(posture?.admin_hash_secret_hardened),
      },
      {
        name: "Preset Signing Secret",
        ok: Boolean(posture?.preset_bundle_secret_hardened),
      },
      {
        name: "Preset Key Rotation",
        ok: !Boolean(posture?.preset_bundle_rotation_required),
      },
      {
        name: "Default Admin Keys Removed",
        ok: !Boolean(posture?.default_admin_keys_present),
      },
      {
        name: "Security Headers",
        ok: Boolean(posture?.security_headers_enabled),
      },
      {
        name: "Auth Lockout",
        ok: Boolean(posture?.admin_auth_lockout_enabled),
      },
      {
        name: "Policy Enforcement",
        ok: Boolean(posture?.policy_enforcement_enabled),
      },
      {
        name: "Log Retention",
        ok: Boolean(posture?.log_retention_enabled),
      },
    ],
    [posture]
  );

  const strictMode = Boolean(posture?.strict_mode);
  const healthy = warnings.length === 0;

  return (
    <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-display text-lg text-emerald-300">Security Posture</h2>
        <div className="flex flex-wrap gap-2 text-xs">
          <span className={`rounded-full border px-2 py-1 ${statusClass(healthy)}`}>
            {healthy ? "Hardened" : "Needs Attention"}
          </span>
          <span className={`rounded-full border px-2 py-1 ${statusClass(strictMode)}`}>
            strict mode {strictMode ? "on" : "off"}
          </span>
        </div>
      </div>



      {purgeInfo ? (
        <div className="mb-4 rounded-md border border-emerald-500/30 bg-emerald-950/30 px-3 py-2 text-sm text-emerald-200">
          {purgeInfo}
        </div>
      ) : null}

      {!posture ? (
        <p className="text-sm text-slate-400">Loading security posture...</p>
      ) : null}

      {posture ? (
        <>
          <div className="mb-4 grid gap-2 md:grid-cols-2 xl:grid-cols-3">
            {hardeningChecks.map((check) => (
              <div
                key={check.name}
                className={`rounded-md border px-3 py-2 text-sm ${statusClass(check.ok)}`}
              >
                <div className="font-semibold">{check.name}</div>
                <div className="text-xs uppercase tracking-wider">{check.ok ? "OK" : "Fail"}</div>
              </div>
            ))}
          </div>

          <div className="mb-4 grid gap-2 md:grid-cols-2 xl:grid-cols-9">
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              body limit: {Number(posture.request_body_limit_bytes || 0).toLocaleString()} bytes
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              lockout: {posture.admin_auth_max_failures} fails / {posture.admin_auth_window_seconds}s
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              lock seconds: {posture.admin_auth_lock_seconds}
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              trust proxy: {posture.trust_proxy_headers ? "enabled" : "disabled"}
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              active policies: {Number(posture.active_security_policies || 0)}
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              preset rotation due: {posture.preset_bundle_rotation_due ? "yes" : posture.preset_bundle_rotation_due_soon ? "soon" : "no"}
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              previous preset key active: {posture.preset_bundle_previous_secret_active ? "yes" : "no"}
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              log retention: {posture.log_retention_enabled ? `${posture.log_retention_days} days` : "disabled"}
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              last log purge: {formatTimestamp(posture.log_last_purge_at)}
            </div>
            <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              last purge count: {typeof posture.log_last_purge_count === "number" ? posture.log_last_purge_count : "-"}
            </div>
          </div>

          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-slate-400">Manual log purge requires manage scope.</span>
            <button
              type="button"
              onClick={handlePurge}
              disabled={purgeBusy || !manageKey}
              className="rounded-md border border-amber-500/40 bg-amber-950/30 px-3 py-2 text-xs font-semibold text-amber-200 transition hover:bg-amber-900/40 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {purgeBusy ? "Purging..." : "Purge Logs"}
            </button>
          </div>

          <div className="mb-4 rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            policy cache ttl: {Number(posture.security_policy_cache_ttl_seconds || 0)}s
          </div>

          <div className="mb-4 rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            cors origins: {Array.isArray(posture.cors_origins) && posture.cors_origins.length > 0 ? posture.cors_origins.join(", ") : "none"}
          </div>

          <div>
            <h3 className="mb-2 text-sm font-semibold text-slate-200">Warnings</h3>
            {warnings.length === 0 ? (
              <p className="text-sm text-emerald-300">No active warnings.</p>
            ) : (
              <ul className="grid gap-2">
                {warnings.map((warning) => (
                  <li
                    key={warning}
                    className="rounded-md border border-red-500/30 bg-red-950/20 px-3 py-2 text-sm text-red-200"
                  >
                    {token(warning)}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}













