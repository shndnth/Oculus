import { useCallback, useEffect, useMemo, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";
const ADMIN_MANAGE_API_KEY = import.meta.env.VITE_ADMIN_MANAGE_API_KEY || "";

function formatTimestamp(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toISOString().replace("T", " ").replace(".000Z", "Z");
}

function formatSeconds(value) {
  const seconds = Number(value);
  if (!Number.isFinite(seconds) || seconds < 0) return "-";
  if (seconds < 60) return `${Math.floor(seconds)}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ${minutes % 60}m`;
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}

async function parseError(response, fallback) {
  try {
    const body = await response.json();
    const detail = body?.detail;
    if (typeof detail === "string" && detail.trim()) {
      return detail;
    }
  } catch {
    return fallback;
  }
  return fallback;
}

function badgeClass(state) {
  if (state?.rotation_required) {
    return "text-red-200 bg-red-950/40 border-red-500/30";
  }
  if (state?.rotation_due) {
    return "text-red-200 bg-red-950/40 border-red-500/30";
  }
  if (state?.rotation_due_soon) {
    return "text-amber-200 bg-amber-950/30 border-amber-500/30";
  }
  return "text-emerald-200 bg-emerald-900/20 border-emerald-500/30";
}

function badgeLabel(state) {
  if (state?.rotation_required) return "Rotation Required";
  if (state?.rotation_due) return "Rotation Due";
  if (state?.rotation_due_soon) return "Rotation Soon";
  return "Healthy";
}

export default function PresetSigningPanel() {
  const manageKey = ADMIN_MANAGE_API_KEY || ADMIN_API_KEY;
  const manageEnabled = Boolean(manageKey);

  const [state, setState] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [actionInfo, setActionInfo] = useState("");
  const [busy, setBusy] = useState(false);
  const [overlapSeconds, setOverlapSeconds] = useState(900);
  const [retireImmediately, setRetireImmediately] = useState(false);
  const [secretReveal, setSecretReveal] = useState("");

  const fetchState = useCallback(
    async ({ silent = false, cancelled = () => false } = {}) => {
      if (!silent && !cancelled()) {
        setLoading(true);
      }

      if (!manageEnabled) {
        if (!cancelled()) {
          setState(null);
          setError("Manage-scope API key is required to view preset signing keys.");
          if (!silent) {
            setLoading(false);
          }
        }
        return;
      }

      try {
        const response = await fetch(`${API_BASE}/v1/security/presets/keys`, {
          headers: { "x-api-key": manageKey },
        });
        if (!response.ok) {
          throw new Error(await parseError(response, `Preset key inventory failed with HTTP ${response.status}`));
        }
        const body = await response.json();
        if (cancelled()) {
          return;
        }
        setState(body || null);
        setError("");
      } catch (err) {
        if (!cancelled()) {
          setState(null);
          setError(String(err));
        }
      } finally {
        if (!silent && !cancelled()) {
          setLoading(false);
        }
      }
    },
    [manageEnabled, manageKey]
  );

  useEffect(() => {
    let cancelled = false;
    const cancelledCheck = () => cancelled;

    void fetchState({ cancelled: cancelledCheck });
    const timer = setInterval(() => {
      void fetchState({ silent: true, cancelled: cancelledCheck });
    }, 10000);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [fetchState]);

  const handleRotate = useCallback(async () => {
    if (!manageEnabled) {
      setActionError("Manage-scope API key is required to rotate preset signing keys.");
      return;
    }

    const overlap = retireImmediately ? 0 : Math.max(0, Number(overlapSeconds) || 0);
    if (!retireImmediately && overlap > 604800) {
      setActionError("Overlap seconds must be 0..604800.");
      return;
    }

    setBusy(true);
    setActionError("");
    setActionInfo("");
    setSecretReveal("");

    try {
      const response = await fetch(`${API_BASE}/v1/security/presets/keys/rotate`, {
        method: "POST",
        headers: {
          "x-api-key": manageKey,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          overlap_seconds: overlap,
          retire_previous_immediately: Boolean(retireImmediately),
        }),
      });

      if (!response.ok) {
        throw new Error(await parseError(response, `Preset signing key rotation failed with HTTP ${response.status}`));
      }

      const body = await response.json();
      setState(body?.state || null);
      setSecretReveal(String(body?.new_secret || ""));
      setActionInfo("Preset signing key rotated. Store the new secret securely.");
    } catch (err) {
      setActionError(String(err));
    } finally {
      setBusy(false);
    }
  }, [manageEnabled, manageKey, overlapSeconds, retireImmediately]);

  const overlapLabel = useMemo(
    () => formatSeconds(state?.previous_overlap_seconds),
    [state?.previous_overlap_seconds]
  );

  return (
    <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-display text-lg text-emerald-300">Preset Signing Key Rotation</h2>
        <span className={`rounded-full border px-2 py-1 text-xs font-semibold uppercase ${badgeClass(state)}`}>
          {badgeLabel(state)}
        </span>
      </div>

      {error ? (
        <div className="mb-4 rounded-md border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">
          {error}
        </div>
      ) : null}

      {actionError ? (
        <div className="mb-4 rounded-md border border-red-500/30 bg-red-950/40 px-3 py-2 text-sm text-red-200">
          {actionError}
        </div>
      ) : null}

      {actionInfo ? (
        <div className="mb-4 rounded-md border border-emerald-500/30 bg-emerald-950/30 px-3 py-2 text-sm text-emerald-200">
          {actionInfo}
        </div>
      ) : null}

      {loading && !state ? <p className="mb-4 text-sm text-slate-400">Loading preset signing key state...</p> : null}

      {state ? (
        <div className="mb-4 grid gap-2 md:grid-cols-2 xl:grid-cols-3">
          <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            current fingerprint: <span className="font-mono text-emerald-200">{state.current_key_fingerprint || "-"}</span>
          </div>
          <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            previous fingerprint: <span className="font-mono text-slate-300">{state.previous_key_fingerprint || "-"}</span>
          </div>
          <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            rotated at: {formatTimestamp(state.rotated_at)}
          </div>
          <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            previous valid until: {formatTimestamp(state.previous_not_after)}
          </div>
          <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            overlap remaining: {overlapLabel}
          </div>
          <div className="rounded-md border border-slate-600/60 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
            age/max: {typeof state.age_days === "number" ? state.age_days : "-"}/{state.max_age_days} days
          </div>
        </div>
      ) : null}

      <div className="grid gap-3 md:grid-cols-3">
        <label className="text-sm text-slate-300">
          Overlap Seconds
          <input
            type="number"
            min="0"
            max="604800"
            disabled={busy || retireImmediately}
            value={overlapSeconds}
            onChange={(event) => setOverlapSeconds(event.target.value)}
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2 disabled:opacity-50"
          />
        </label>

        <label className="flex items-end gap-2 text-sm text-slate-300">
          <input
            type="checkbox"
            checked={retireImmediately}
            disabled={busy}
            onChange={(event) => setRetireImmediately(event.target.checked)}
            className="h-4 w-4 rounded border-slate-500 bg-slate-900 text-emerald-500"
          />
          Retire previous immediately
        </label>

        <div className="flex items-end">
          <button
            type="button"
            onClick={handleRotate}
            disabled={busy || !manageEnabled}
            className="w-full rounded-md border border-emerald-500/40 bg-emerald-900/30 px-4 py-2 text-sm font-semibold text-emerald-200 transition hover:bg-emerald-900/50 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busy ? "Rotating..." : "Rotate Signing Key"}
          </button>
        </div>
      </div>

      {secretReveal ? (
        <div className="mt-4 rounded-md border border-amber-500/40 bg-amber-950/20 p-3">
          <div className="mb-2 flex items-center justify-between gap-2">
            <p className="text-sm font-semibold text-amber-200">New preset signing secret (one-time display)</p>
            <button
              type="button"
              onClick={() => setSecretReveal("")}
              className="rounded border border-slate-500/40 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800/50"
            >
              Hide
            </button>
          </div>
          <pre className="overflow-x-auto rounded bg-slate-950/80 p-3 font-mono text-xs text-emerald-200">{secretReveal}</pre>
        </div>
      ) : null}
    </div>
  );
}
