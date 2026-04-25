import { useCallback, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";

export default function LoginPage({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const handleSubmit = useCallback(
    async (e) => {
      e.preventDefault();
      if (!username.trim() || !password.trim()) {
        setError("Username and password are required.");
        return;
      }
      setBusy(true);
      setError("");
      try {
        const response = await fetch(`${API_BASE}/v1/auth/login`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ username: username.trim(), password }),
        });
        if (!response.ok) {
          const body = await response.json().catch(() => ({}));
          throw new Error(body?.detail || `Login failed (HTTP ${response.status})`);
        }
        const data = await response.json();
        onLogin(data);
      } catch (err) {
        setError(String(err?.message || err));
      } finally {
        setBusy(false);
      }
    },
    [username, password, onLogin]
  );

  return (
    <div className="min-h-screen flex items-center justify-center text-emerald-100">
      <div className="bg-mesh" />
      <div className="relative w-full max-w-md mx-4">
        {/* Logo */}
        <div className="text-center mb-8">
          <svg className="h-16 w-16 mx-auto text-emerald-400 mb-4" viewBox="0 0 40 40" fill="none" stroke="currentColor" strokeWidth="1.5">
            <path
              d="M2 20 C2 20, 10 6, 20 6 C30 6, 38 20, 38 20 C38 20, 30 34, 20 34 C10 34, 2 20, 2 20 Z"
              fill="rgba(52, 211, 153, 0.08)"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <circle cx="20" cy="20" r="8" fill="rgba(52, 211, 153, 0.15)" />
            <circle cx="20" cy="20" r="3.5" fill="currentColor" opacity="0.9" />
            <circle cx="22" cy="18" r="1.5" fill="#d1fae5" opacity="0.7" />
          </svg>
          <p className="font-mono text-[10px] uppercase tracking-[0.3em] text-emerald-400/70">
            Oculus Control Plane
          </p>
          <h1 className="font-display text-2xl font-semibold text-emerald-300 mt-1">
            Sign In
          </h1>
        </div>

        {/* Card */}
        <form
          onSubmit={handleSubmit}
          className="rounded-2xl border border-slate-700/80 bg-slate-900/50 backdrop-blur-xl p-8 ring-1 ring-slate-700/50 shadow-2xl shadow-emerald-950/20"
        >
          {error && (
            <div className="mb-6 rounded-lg border border-red-500/30 bg-red-950/30 px-4 py-3 text-sm text-red-200">
              {error}
            </div>
          )}

          <label className="block mb-5">
            <span className="text-sm font-medium text-slate-300">Username</span>
            <input
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="mt-2 w-full rounded-xl border border-slate-600/80 bg-slate-950/80 px-4 py-3 text-sm text-emerald-100 outline-none ring-emerald-500/50 transition focus:border-emerald-500/50 focus:ring-2 placeholder:text-slate-500"
              placeholder="admin"
              disabled={busy}
            />
          </label>

          <label className="block mb-6">
            <span className="text-sm font-medium text-slate-300">Password</span>
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-2 w-full rounded-xl border border-slate-600/80 bg-slate-950/80 px-4 py-3 text-sm text-emerald-100 outline-none ring-emerald-500/50 transition focus:border-emerald-500/50 focus:ring-2 placeholder:text-slate-500"
              placeholder="••••••••"
              disabled={busy}
            />
          </label>

          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-xl border border-emerald-500/40 bg-gradient-to-r from-emerald-600/80 to-cyan-600/80 px-4 py-3 text-sm font-semibold text-white shadow-lg shadow-emerald-900/30 transition-all hover:from-emerald-500/90 hover:to-cyan-500/90 hover:shadow-emerald-900/50 disabled:cursor-not-allowed disabled:opacity-50 active:scale-[0.99]"
          >
            {busy ? (
              <span className="flex items-center justify-center gap-2">
                <svg className="h-4 w-4 animate-spin" viewBox="0 0 24 24" fill="none">
                  <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" opacity="0.25" />
                  <path d="M12 2a10 10 0 019.95 9" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
                </svg>
                Signing in...
              </span>
            ) : (
              "Sign In"
            )}
          </button>

          <p className="mt-6 text-center text-[11px] text-slate-500">
            Configure users via <code className="text-slate-400">DASHBOARD_USERS</code> env variable
          </p>
        </form>
      </div>
    </div>
  );
}
