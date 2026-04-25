import { useCallback, useEffect, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";

const SUPPORTED_EVENTS = [
  { id: "security_policy_block", label: "Policy Block" },
  { id: "request_blocked", label: "Request Blocked" },
  { id: "admin_auth_locked", label: "Auth Lockout" },
  { id: "rate_limit_ip", label: "Rate Limited" },
  { id: "auth_login_failed", label: "Login Failed" },
  { id: "security_policy_simulate", label: "Simulate Match" },
];

export default function WebhookSettingsPanel({ fetchHeaders, externalData, addToast }) {
  const [url, setUrl] = useState("");
  const [events, setEvents] = useState([]);
  const [hmacSecret, setHmacSecret] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [testResult, setTestResult] = useState(null);
  const [hasExisting, setHasExisting] = useState(false);

  useEffect(() => {
    if (externalData) {
      setUrl(externalData.url || "");
      setEvents(externalData.events || []);
      setEnabled(externalData.enabled || false);
      setHasExisting(!!externalData.url);
    }
  }, [externalData]);

  const toggleEvent = useCallback((eventId) => {
    setEvents((prev) =>
      prev.includes(eventId) ? prev.filter((e) => e !== eventId) : [...prev, eventId]
    );
  }, []);

  const save = useCallback(async () => {
    if (!url.trim()) return;
    if (events.length === 0) {
      addToast?.("Select at least one event.", { tone: "red" });
      return;
    }
    setBusy(true);
    try {
      const body = { url: url.trim(), events, enabled };
      if (hmacSecret.trim()) body.hmac_secret = hmacSecret.trim();
      const resp = await fetch(`${API_BASE}/v1/settings/webhook`, {
        method: "POST",
        headers: { ...fetchHeaders, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      addToast?.("Webhook configuration saved.", { tone: "emerald" });
      setHmacSecret("");
      setHasExisting(true);
    } catch (err) {
      addToast?.(`Save failed: ${err.message}`, { tone: "red" });
    } finally {
      setBusy(false);
    }
  }, [url, events, enabled, hmacSecret, fetchHeaders, addToast]);

  const sendTest = useCallback(async () => {
    setTestResult(null);
    setBusy(true);
    try {
      const resp = await fetch(`${API_BASE}/v1/settings/webhook/test`, {
        method: "POST",
        headers: fetchHeaders,
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        setTestResult(data);
        addToast?.(data.success ? "Test delivered!" : `Test failed: ${data.error}`, {
          tone: data.success ? "emerald" : "red",
        });
      } else {
        setTestResult({ success: false, error: data?.detail || `HTTP ${resp.status}` });
        addToast?.(`Test failed: ${data?.detail || resp.status}`, { tone: "red" });
      }
    } catch (err) {
      setTestResult({ success: false, error: err.message });
      addToast?.(`Test failed: ${err.message}`, { tone: "red" });
    } finally {
      setBusy(false);
    }
  }, [fetchHeaders, addToast]);

  return (
    <section className="rounded-2xl border border-slate-700/80 bg-slate-900/50 backdrop-blur-xl p-6 ring-1 ring-slate-700/50">
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center gap-3">
          <div className="flex items-center justify-center h-10 w-10 rounded-xl bg-gradient-to-br from-violet-600/30 to-fuchsia-600/30 border border-violet-500/20">
            <svg className="h-5 w-5 text-violet-300" viewBox="0 0 20 20" fill="currentColor">
              <path d="M3.105 2.289a.75.75 0 00-.826.95l1.414 4.925A1.5 1.5 0 005.135 9.25h6.115a.75.75 0 010 1.5H5.135a1.5 1.5 0 00-1.442 1.086l-1.414 4.926a.75.75 0 00.826.95 28.896 28.896 0 0015.293-7.154.75.75 0 000-1.115A28.897 28.897 0 003.105 2.289z" />
            </svg>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Webhook Notifications</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Receive real-time alerts when security events occur
            </p>
          </div>
        </div>
        <label className="relative inline-flex cursor-pointer items-center gap-2">
          <input
            type="checkbox"
            className="peer sr-only"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          <div className="h-6 w-11 rounded-full bg-slate-700 peer-checked:bg-emerald-600 peer-focus:ring-2 peer-focus:ring-emerald-500/40 transition-colors after:content-[''] after:absolute after:top-0.5 after:left-[2px] after:h-5 after:w-5 after:rounded-full after:bg-white after:shadow after:transition-all peer-checked:after:translate-x-full" />
          <span className="text-xs text-slate-400">{enabled ? "Active" : "Disabled"}</span>
        </label>
      </div>

      <div className="space-y-5">
        {/* URL */}
        <label className="block">
          <span className="text-xs font-medium text-slate-300 mb-1.5 block">Endpoint URL</span>
          <input
            type="url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="w-full rounded-xl border border-slate-600/80 bg-slate-950/80 px-4 py-2.5 text-sm text-emerald-100 outline-none transition focus:border-emerald-500/50 focus:ring-2 ring-emerald-500/40 placeholder:text-slate-500"
            placeholder="https://hooks.slack.com/services/..."
            disabled={busy}
          />
        </label>

        {/* Events */}
        <div>
          <span className="text-xs font-medium text-slate-300 mb-2 block">Event Types</span>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
            {SUPPORTED_EVENTS.map(({ id, label }) => (
              <button
                key={id}
                onClick={() => toggleEvent(id)}
                type="button"
                className={`rounded-lg border px-3 py-2 text-xs font-medium transition-all ${
                  events.includes(id)
                    ? "border-emerald-500/50 bg-emerald-950/40 text-emerald-300 ring-1 ring-emerald-500/30"
                    : "border-slate-700/60 bg-slate-800/40 text-slate-400 hover:border-slate-600 hover:text-slate-300"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* HMAC Secret */}
        <label className="block">
          <span className="text-xs font-medium text-slate-300 mb-1.5 block">
            HMAC Secret {hasExisting && <span className="text-slate-500">(leave blank to keep existing)</span>}
          </span>
          <input
            type="password"
            value={hmacSecret}
            onChange={(e) => setHmacSecret(e.target.value)}
            className="w-full rounded-xl border border-slate-600/80 bg-slate-950/80 px-4 py-2.5 text-sm text-emerald-100 outline-none transition focus:border-emerald-500/50 focus:ring-2 ring-emerald-500/40 placeholder:text-slate-500"
            placeholder="Optional HMAC signing secret"
            disabled={busy}
          />
        </label>

        {/* Actions */}
        <div className="flex items-center gap-3 pt-2">
          <button
            onClick={save}
            disabled={busy || !url.trim()}
            className="rounded-xl border border-emerald-500/40 bg-gradient-to-r from-emerald-600/80 to-cyan-600/80 px-5 py-2 text-sm font-semibold text-white shadow-lg shadow-emerald-900/30 transition-all hover:from-emerald-500/90 hover:to-cyan-500/90 disabled:cursor-not-allowed disabled:opacity-50 active:scale-[0.98]"
          >
            {busy ? "Saving..." : "Save Configuration"}
          </button>
          {hasExisting && (
            <button
              onClick={sendTest}
              disabled={busy}
              className="rounded-xl border border-slate-600/80 bg-slate-800/60 px-5 py-2 text-sm font-medium text-slate-200 transition hover:bg-slate-800 hover:border-slate-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Send Test
            </button>
          )}
        </div>

        {/* Test Result */}
        {testResult && (
          <div
            className={`rounded-lg border px-4 py-3 text-sm ${
              testResult.success
                ? "border-emerald-500/30 bg-emerald-950/30 text-emerald-200"
                : "border-red-500/30 bg-red-950/30 text-red-200"
            }`}
          >
            {testResult.success
              ? `✓ Delivered - HTTP ${testResult.status_code}`
              : `✗ Failed - ${testResult.error}`}
          </div>
        )}
      </div>
    </section>
  );
}
