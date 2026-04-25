import { useCallback, useEffect, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";

const PROVIDERS = [
  { id: "turnstile", label: "Cloudflare Turnstile" },
  { id: "recaptcha", label: "Google reCAPTCHA" },
];

export default function CaptchaSettingsPanel({ fetchHeaders, externalData, addToast }) {
  const [provider, setProvider] = useState("turnstile");
  const [siteKey, setSiteKey] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [hasExisting, setHasExisting] = useState(false);

  useEffect(() => {
    if (externalData) {
      setProvider(externalData.provider || "turnstile");
      setSiteKey(externalData.site_key || "");
      setEnabled(externalData.enabled || false);
      setHasExisting(!!externalData.site_key || externalData.has_secret_key);
    }
  }, [externalData]);

  const save = useCallback(async () => {
    if (!siteKey.trim()) {
      addToast?.("Site key is required.", { tone: "red" });
      return;
    }
    if (!secretKey.trim() && !hasExisting) {
      addToast?.("Secret key is required.", { tone: "red" });
      return;
    }
    setBusy(true);
    try {
      const body = {
        provider,
        site_key: siteKey.trim(),
        secret_key: secretKey.trim() || "unchanged",
        enabled,
      };
      const resp = await fetch(`${API_BASE}/v1/settings/captcha`, {
        method: "POST",
        headers: { ...fetchHeaders, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      addToast?.("CAPTCHA configuration saved.", { tone: "emerald" });
      setSecretKey("");
      setHasExisting(true);
    } catch (err) {
      addToast?.(`Save failed: ${err.message}`, { tone: "red" });
    } finally {
      setBusy(false);
    }
  }, [provider, siteKey, secretKey, enabled, fetchHeaders, addToast, hasExisting]);

  return (
    <section className="rounded-2xl border border-slate-700/80 bg-slate-900/50 backdrop-blur-xl p-6 ring-1 ring-slate-700/50">
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center gap-3">
          <div className="flex items-center justify-center h-10 w-10 rounded-xl bg-gradient-to-br from-amber-600/30 to-orange-600/30 border border-amber-500/20">
            <svg className="h-5 w-5 text-amber-300" viewBox="0 0 20 20" fill="currentColor">
              <path fillRule="evenodd" d="M10 1a4.5 4.5 0 00-4.5 4.5V9H5a2 2 0 00-2 2v6a2 2 0 002 2h10a2 2 0 002-2v-6a2 2 0 00-2-2h-.5V5.5A4.5 4.5 0 0010 1zm3 8V5.5a3 3 0 10-6 0V9h6z" clipRule="evenodd" />
            </svg>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-100">CAPTCHA Challenge Fallback</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Present a CAPTCHA when the bot score is borderline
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
        {/* Provider */}
        <div>
          <span className="text-xs font-medium text-slate-300 mb-2 block">Provider</span>
          <div className="flex gap-2">
            {PROVIDERS.map(({ id, label }) => (
              <button
                key={id}
                type="button"
                onClick={() => setProvider(id)}
                className={`rounded-lg border px-4 py-2 text-xs font-medium transition-all ${
                  provider === id
                    ? "border-amber-500/50 bg-amber-950/40 text-amber-300 ring-1 ring-amber-500/30"
                    : "border-slate-700/60 bg-slate-800/40 text-slate-400 hover:border-slate-600 hover:text-slate-300"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Site Key */}
        <label className="block">
          <span className="text-xs font-medium text-slate-300 mb-1.5 block">Site Key</span>
          <input
            type="text"
            value={siteKey}
            onChange={(e) => setSiteKey(e.target.value)}
            className="w-full rounded-xl border border-slate-600/80 bg-slate-950/80 px-4 py-2.5 text-sm text-emerald-100 outline-none transition focus:border-amber-500/50 focus:ring-2 ring-amber-500/40 placeholder:text-slate-500"
            placeholder="0x4AAAAAAxxxxxxxxxxxxxxxx"
            disabled={busy}
          />
        </label>

        {/* Secret Key */}
        <label className="block">
          <span className="text-xs font-medium text-slate-300 mb-1.5 block">
            Secret Key {hasExisting && <span className="text-slate-500">(leave blank to keep existing)</span>}
          </span>
          <input
            type="password"
            value={secretKey}
            onChange={(e) => setSecretKey(e.target.value)}
            className="w-full rounded-xl border border-slate-600/80 bg-slate-950/80 px-4 py-2.5 text-sm text-emerald-100 outline-none transition focus:border-amber-500/50 focus:ring-2 ring-amber-500/40 placeholder:text-slate-500"
            placeholder="0x4AAAAAAxxxxxxxxxxxxxxxx"
            disabled={busy}
          />
        </label>

        {/* Info Box */}
        <div className="rounded-lg border border-slate-700/40 bg-slate-800/30 px-4 py-3 text-xs text-slate-400">
          <p className="font-medium text-slate-300 mb-1">How it works</p>
          When a visitor receives a <code className="text-amber-300/80 text-[11px]">challenge</code> decision
          and CAPTCHA is enabled, the SDK will present a {provider === "turnstile" ? "Cloudflare Turnstile" : "Google reCAPTCHA"} widget instead of or alongside
          the proof-of-work challenge. The token is validated server-side via <code className="text-amber-300/80 text-[11px]">POST /v1/captcha/validate</code>.
        </div>

        {/* Save */}
        <div className="pt-2">
          <button
            onClick={save}
            disabled={busy || !siteKey.trim()}
            className="rounded-xl border border-amber-500/40 bg-gradient-to-r from-amber-600/80 to-orange-600/80 px-5 py-2 text-sm font-semibold text-white shadow-lg shadow-amber-900/30 transition-all hover:from-amber-500/90 hover:to-orange-500/90 disabled:cursor-not-allowed disabled:opacity-50 active:scale-[0.98]"
          >
            {busy ? "Saving..." : "Save Configuration"}
          </button>
        </div>
      </div>
    </section>
  );
}
