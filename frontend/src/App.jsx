import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  Cell,
  XAxis,
  YAxis,
} from "recharts";
import AdminKeysTable from "./components/AdminKeysTable";
import RequestTable from "./components/RequestTable";
import StatsCard from "./components/StatsCard";
import AuditEventsPanel from "./components/AuditEventsPanel";
import SecurityPosturePanel from "./components/SecurityPosturePanel";
import SecurityPolicyPanel from "./components/SecurityPolicyPanel";
import PresetSigningPanel from "./components/PresetSigningPanel";
import ChallengeFunnelPanel from "./components/ChallengeFunnelPanel";
import TopIPsPanel from "./components/TopIPsPanel";
import SystemHealthPanel from "./components/SystemHealthPanel";
import ThreatMap from "./components/ThreatMap";
import ToastContainer, { useToasts } from "./components/ToastContainer";
import CommandPalette from "./components/CommandPalette";
import LoginPage from "./components/LoginPage";
import WebhookSettingsPanel from "./components/WebhookSettingsPanel";
import CaptchaSettingsPanel from "./components/CaptchaSettingsPanel";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";
const ADMIN_MANAGE_API_KEY = import.meta.env.VITE_ADMIN_MANAGE_API_KEY || "";

const POLL_INTERVAL = 5000; // ms

const initialStats = {
  total_requests: 0,
  blocked_count: 0,
  avg_threat_score: 0,
  avg_confidence: 0,
  recent_logs: [],
  timeseries: [],
  reason_breakdown: [],
  risk_bands: { critical: 0, high: 0, medium: 0, low: 0 },
  policy_counts: { allow: 0, challenge: 0, block: 0 },
  challenge_stats: { issued: 0, solved: 0, expired: 0, failed: 0 },
};

const initialKeyInventory = { now: "", keys: [] };
const initialCreateForm = {
  key_id: "", scopes: "read_stats", description: "", status: "active",
  not_before: "", not_after: "", secret: "",
};

// --- Tab definitions with SVG icons -------------------------------------
const TAB_ICONS = {
  overview: (
    <svg className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
      <path d="M10 12.5a2.5 2.5 0 100-5 2.5 2.5 0 000 5z" />
      <path fillRule="evenodd" d="M.664 10.59a1.651 1.651 0 010-1.186A10.004 10.004 0 0110 3c4.257 0 7.893 2.66 9.336 6.41.147.381.146.804 0 1.186A10.004 10.004 0 0110 17c-4.257 0-7.893-2.66-9.336-6.41zM14 10a4 4 0 11-8 0 4 4 0 018 0z" clipRule="evenodd" />
    </svg>
  ),
  threats: (
    <svg className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M10.362 1.093a.75.75 0 00-.724 0L2.523 5.018 10 9.143l7.477-4.125-7.115-3.925zM18 6.443l-7.25 4v8.25l6.862-3.786A.75.75 0 0018 14.25V6.443zm-8.75 12.25v-8.25l-7.25-4v7.807a.75.75 0 00.388.657l6.862 3.786z" clipRule="evenodd" />
    </svg>
  ),
  policies: (
    <svg className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M9.661 2.237a.75.75 0 01.678 0 17.745 17.745 0 006.608 2.39A.75.75 0 0117.25 5.25v5.5A7.25 7.25 0 0110.395 18a.75.75 0 01-.79 0A7.25 7.25 0 012.75 10.75v-5.5a.75.75 0 01.303-.623 17.745 17.745 0 006.608-2.39z" clipRule="evenodd" />
    </svg>
  ),
  keys: (
    <svg className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M8 7a5 5 0 113.61 4.804l-1.903 1.903A.75.75 0 019.354 14H8v1.25a.75.75 0 01-.75.75h-1.5a.75.75 0 01-.75-.75V14H3.75a.75.75 0 01-.75-.75v-1.5a.75.75 0 01.22-.53l4.394-4.394A5.002 5.002 0 018 7zm5-3a.75.75 0 000 1.5A1.5 1.5 0 0114.5 7 .75.75 0 0016 7a3 3 0 00-3-3z" clipRule="evenodd" />
    </svg>
  ),
  audit: (
    <svg className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M4.5 2A1.5 1.5 0 003 3.5v13A1.5 1.5 0 004.5 18h11a1.5 1.5 0 001.5-1.5V7.621a1.5 1.5 0 00-.44-1.06l-4.122-4.122A1.5 1.5 0 0011.378 2H4.5zm2.25 8.5a.75.75 0 000 1.5h6.5a.75.75 0 000-1.5h-6.5zm0 3a.75.75 0 000 1.5h6.5a.75.75 0 000-1.5h-6.5z" clipRule="evenodd" />
    </svg>
  ),
  posture: (
    <svg className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M16.403 12.652a3 3 0 000-5.304 3 3 0 00-3.75-3.751 3 3 0 00-5.305 0 3 3 0 00-3.751 3.75 3 3 0 000 5.305 3 3 0 003.75 3.751 3 3 0 005.305 0 3 3 0 003.751-3.75zm-2.546-4.46a.75.75 0 00-1.214-.882l-3.483 4.79-1.88-1.88a.75.75 0 10-1.06 1.061l2.5 2.5a.75.75 0 001.137-.089l4-5.5z" clipRule="evenodd" />
    </svg>
  ),
  settings: (
    <svg className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M7.84 1.804A1 1 0 018.82 1h2.36a1 1 0 01.98.804l.331 1.652a6.993 6.993 0 011.929 1.115l1.598-.54a1 1 0 011.186.447l1.18 2.044a1 1 0 01-.205 1.251l-1.267 1.113a7.047 7.047 0 010 2.228l1.267 1.113a1 1 0 01.206 1.25l-1.18 2.045a1 1 0 01-1.187.447l-1.598-.54a6.993 6.993 0 01-1.929 1.115l-.33 1.652a1 1 0 01-.98.804H8.82a1 1 0 01-.98-.804l-.331-1.652a6.993 6.993 0 01-1.929-1.115l-1.598.54a1 1 0 01-1.186-.447l-1.18-2.044a1 1 0 01.205-1.251l1.267-1.114a7.05 7.05 0 010-2.227L1.821 7.773a1 1 0 01-.206-1.25l1.18-2.045a1 1 0 011.187-.447l1.598.54A6.993 6.993 0 017.51 3.456l.33-1.652zM10 13a3 3 0 100-6 3 3 0 000 6z" clipRule="evenodd" />
    </svg>
  ),
};

const TABS = [
  { id: "overview", label: "Overview" },
  { id: "threats", label: "Threats" },
  { id: "policies", label: "Policies" },
  { id: "keys", label: "Keys" },
  { id: "audit", label: "Audit" },
  { id: "posture", label: "Posture" },
  { id: "settings", label: "Settings" },
];

function parseScopes(raw) {
  const values = String(raw || "")
    .split(/[,\s]+/)
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  return [...new Set(values)];
}

function toIso(value, fieldName) {
  const candidate = String(value || "").trim();
  if (!candidate) return undefined;
  const parsed = new Date(candidate);
  if (Number.isNaN(parsed.getTime())) throw new Error(`Invalid ${fieldName} datetime.`);
  return parsed.toISOString();
}

async function getApiError(response, fallback) {
  try {
    const body = await response.json();
    const detail = body?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
    if (Array.isArray(detail) && detail.length > 0)
      return detail.map((e) => String(e?.msg || e?.type || "").trim()).filter(Boolean).join(", ");
    if (detail && typeof detail === "object") return JSON.stringify(detail);
  } catch {
    return fallback;
  }
  return fallback;
}

// --- Oculus Eye Logo -----------------------------------------------------
function OculusLogo() {
  return (
    <svg className="h-8 w-8 text-emerald-400" viewBox="0 0 40 40" fill="none" stroke="currentColor" strokeWidth="1.5">
      {/* Outer eye shape */}
      <path
        d="M2 20 C2 20, 10 6, 20 6 C30 6, 38 20, 38 20 C38 20, 30 34, 20 34 C10 34, 2 20, 2 20 Z"
        fill="rgba(52, 211, 153, 0.08)"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* Iris */}
      <circle cx="20" cy="20" r="8" fill="rgba(52, 211, 153, 0.15)" />
      {/* Pupil */}
      <circle cx="20" cy="20" r="3.5" fill="currentColor" opacity="0.9" />
      {/* Highlight */}
      <circle cx="22" cy="18" r="1.5" fill="#d1fae5" opacity="0.7" />
    </svg>
  );
}

// --- Countdown ring ------------------------------------------------------
function RefreshRing({ tickMs, totalMs }) {
  const r = 10;
  const circ = 2 * Math.PI * r;
  const progress = Math.max(0, Math.min(1, tickMs / totalMs));
  const dash = circ * (1 - progress);
  return (
    <svg width={26} height={26} viewBox="0 0 26 26" className="flex-shrink-0">
      <circle cx={13} cy={13} r={r} fill="none" stroke="#1f2937" strokeWidth={3} />
      <circle
        cx={13} cy={13} r={r} fill="none"
        stroke="#34d399" strokeWidth={3}
        strokeDasharray={circ}
        strokeDashoffset={dash}
        strokeLinecap="round"
        transform="rotate(-90 13 13)"
        style={{ transition: "stroke-dashoffset 0.5s linear" }}
      />
    </svg>
  );
}

export default function App() {
  const [auth, setAuth] = useState(null); // { access_token, refresh_token, role, username }

  const fetchHeaders = useMemo(() => {
    if (auth?.access_token) {
      return { Authorization: `Bearer ${auth.access_token}` };
    }
    return {};
  }, [auth?.access_token]);

  const hasManageKey = auth?.role === "admin" || auth?.role === "operator";
  const manageKey = "jwt-managed"; // Dummy value to keep prop types happy

  const [activeTab, setActiveTab] = useState("overview");
  const [stats, setStats] = useState(initialStats);
  const [prevStats, setPrevStats] = useState(null);
  const [dashboardData, setDashboardData] = useState({
    top_ips: [],
    health: null,
    audit: null,
    posture: null,
    policies: null,
    webhook: null,
    captcha: null,
  });
  const [keyInventory, setKeyInventory] = useState(initialKeyInventory);
  const [loading, setLoading] = useState(true);
  const [keyInventoryLoading, setKeyInventoryLoading] = useState(true);
  const [error, setError] = useState("");
  const [keyInventoryError, setKeyInventoryError] = useState("");
  const [createForm, setCreateForm] = useState(initialCreateForm);
  const [createBusy, setCreateBusy] = useState(false);
  const [keyActionBusy, setKeyActionBusy] = useState({});
  const [keyActionError, setKeyActionError] = useState("");
  const [keyActionInfo, setKeyActionInfo] = useState("");
  const [secretReveal, setSecretReveal] = useState(null);
  const [tickMs, setTickMs] = useState(0);
  const [paletteOpen, setPaletteOpen] = useState(false);

  // Track timeseries history for sparklines
  const [tsHistory, setTsHistory] = useState([]);

  // Toast system
  const { toasts, addToast, dismissToast } = useToasts(5);

  // Track previous blocked count to detect new blocks
  const prevBlockedRef = useRef(0);

  const setBusyToken = useCallback((token, busy) => {
    setKeyActionBusy((prev) => {
      if (busy) return { ...prev, [token]: true };
      const next = { ...prev };
      delete next[token];
      return next;
    });
  }, []);

  const isActionBusy = useCallback(
    (action, keyId) => Boolean(keyActionBusy[`${action}:${keyId}`]),
    [keyActionBusy]
  );

  // JWT auto-refresh
  const tryRefreshToken = useCallback(async () => {
    if (!auth?.refresh_token) return false;
    try {
      const resp = await fetch(`${API_BASE}/v1/auth/refresh`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ refresh_token: auth.refresh_token }),
      });
      if (!resp.ok) return false;
      const data = await resp.json();
      setAuth(data);
      return true;
    } catch {
      return false;
    }
  }, [auth?.refresh_token]);

  const fetchDashboardSync = useCallback(
    async ({ silent = false, cancelled = () => false } = {}) => {
      if (!silent && !cancelled()) setLoading(true);
      if (!silent && !cancelled()) setKeyInventoryLoading(true);

      try {
        let response = await fetch(`${API_BASE}/v1/dashboard/sync`, { headers: fetchHeaders });
        
        // If 401, try to refresh the JWT token once
        if (response.status === 401 && auth?.refresh_token) {
          const refreshed = await tryRefreshToken();
          if (refreshed) {
            // Retry with new token - will use updated fetchHeaders on next cycle
            return;
          }
          setAuth(null);
          throw new Error("Session expired. Please log in again.");
        }
        
        if (response.status === 401) {
          setAuth(null);
          throw new Error("Session expired. Please log in again.");
        }
        
        if (!response.ok) {
          throw new Error(await getApiError(response, `Dashboard sync failed: HTTP ${response.status}`));
        }
        
        const data = await response.json();
        if (cancelled()) return;

        // Process stats
        if (data.stats) {
          const nextStats = {
            ...initialStats, ...data.stats,
            recent_logs: Array.isArray(data.stats.recent_logs) ? data.stats.recent_logs : [],
            timeseries: Array.isArray(data.stats.timeseries) ? data.stats.timeseries : [],
            reason_breakdown: Array.isArray(data.stats.reason_breakdown) ? data.stats.reason_breakdown : [],
            risk_bands: { ...initialStats.risk_bands, ...(data.stats.risk_bands || {}) },
            policy_counts: { ...initialStats.policy_counts, ...(data.stats.policy_counts || {}) },
            challenge_stats: { ...initialStats.challenge_stats, ...(data.stats.challenge_stats || {}) },
          };

          // Save previous stats for trend arrows
          setStats((current) => {
            setPrevStats(current);
            return nextStats;
          });

          setTsHistory((prev) => {
            const next = [...prev, data.stats.total_requests ?? 0];
            return next.slice(-30);
          });

          // Toast on new blocks
          const newBlocked = Number(data.stats.blocked_count || 0);
          const diff = newBlocked - prevBlockedRef.current;
          if (diff > 0 && prevBlockedRef.current > 0) {
            addToast(`${diff} new request${diff > 1 ? "s" : ""} blocked`, {
              tone: "red",
              detail: `Total blocked: ${newBlocked.toLocaleString()}`,
              duration: 4000,
            });
          }
          prevBlockedRef.current = newBlocked;

          // Toast on new challenges
          const newChallenged = Number(data.stats.challenge_stats?.issued || 0);
          const prevChallenged = Number(stats.challenge_stats?.issued || 0);
          if (newChallenged > prevChallenged && prevChallenged > 0) {
            addToast(`${newChallenged - prevChallenged} new challenge${(newChallenged - prevChallenged) > 1 ? "s" : ""} issued`, {
              tone: "amber",
              duration: 3500,
            });
          }
        }

        // Process key inventory
        if (data.keys) {
          setKeyInventory({ now: data.keys.now || "", keys: Array.isArray(data.keys.keys) ? data.keys.keys : [] });
          setKeyInventoryError("");
        } else if (hasManageKey) {
           setKeyInventoryError("Failed to fetch key inventory.");
        }

        // Process other modules
        setDashboardData({
          top_ips: data.top_ips || [],
          health: data.health || null,
          audit: data.audit || null,
          posture: data.posture || null,
          policies: data.policies || null,
          webhook: data.webhook || null,
          captcha: data.captcha || null,
        });

        setError("");
      } catch (err) {
        if (!cancelled()) {
          setError(String(err));
          setKeyInventoryError(String(err));
        }
      } finally {
        if (!silent && !cancelled()) {
          setLoading(false);
          setKeyInventoryLoading(false);
        }
      }
    },
    [fetchHeaders, hasManageKey, addToast, stats.challenge_stats?.issued, auth?.refresh_token, tryRefreshToken]
  );

  useEffect(() => {
    let cancelled = false;
    const cancelledCheck = () => cancelled;
    
    const load = async () => {
      await fetchDashboardSync({ cancelled: cancelledCheck });
    };
    void load();

    let elapsed = 0;
    const tickTimer = setInterval(() => {
      elapsed += 500;
      setTickMs(elapsed);
      if (elapsed >= POLL_INTERVAL) {
        elapsed = 0;
        setTickMs(0);
        void fetchDashboardSync({ silent: true, cancelled: cancelledCheck });
      }
    }, 500);

    return () => {
      cancelled = true;
      clearInterval(tickTimer);
    };
  }, [fetchDashboardSync]);

  // --- Ctrl+K listener --------------------------------------------------
  useEffect(() => {
    const handleKey = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, []);

  const handlePaletteExecute = useCallback(
    (cmdId) => {
      if (cmdId.startsWith("tab:")) {
        setActiveTab(cmdId.replace("tab:", ""));
      } else if (cmdId === "action:export-csv") {
        // Trigger CSV export
        fetch(`${API_BASE}/v1/stats/export?limit=500`, { headers: fetchHeaders })
          .then((res) => res.blob())
          .then((blob) => {
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `oculus-logs-${new Date().toISOString().slice(0, 10)}.csv`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
            addToast("CSV export downloaded", { tone: "emerald" });
          })
          .catch(() => addToast("CSV export failed", { tone: "red" }));
      } else if (cmdId === "action:refresh") {
        void fetchDashboardSync({ silent: false });
        addToast("Dashboard refresh triggered", { tone: "cyan", duration: 2000 });
      }
    },
    [addToast, fetchDashboardSync, fetchHeaders]
  );

  const handleCreateFormChange = useCallback((event) => {
    const { name, value } = event.target;
    setCreateForm((prev) => ({ ...prev, [name]: value }));
  }, []);

  const refreshKeyInventory = useCallback(async () => {
    await fetchDashboardSync({ silent: true });
  }, [fetchDashboardSync]);

  const handleCreateKey = useCallback(
    async (event) => {
      event.preventDefault();
      if (!hasManageKey) { setKeyActionError("Manage-scope API key is required."); return; }
      setCreateBusy(true); setKeyActionError(""); setKeyActionInfo("");
      try {
        const keyId = String(createForm.key_id || "").trim();
        if (!keyId) throw new Error("Key ID is required.");
        const scopes = parseScopes(createForm.scopes);
        if (scopes.length === 0) throw new Error("At least one scope is required.");
        const body = { key_id: keyId, scopes, status: createForm.status || "active" };
        const description = String(createForm.description || "").trim();
        if (description) body.description = description;
        const secret = String(createForm.secret || "").trim();
        if (secret) body.secret = secret;
        const notBefore = toIso(createForm.not_before, "not_before");
        const notAfter = toIso(createForm.not_after, "not_after");
        if (notBefore) body.not_before = notBefore;
        if (notAfter) body.not_after = notAfter;
        const response = await fetch(`${API_BASE}/v1/admin/keys`, {
          method: "POST",
          headers: { ...fetchHeaders, "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        if (!response.ok) throw new Error(await getApiError(response, `Create failed: HTTP ${response.status}`));
        const payload = await response.json();
        setCreateForm(initialCreateForm);
        setKeyActionInfo(`Created key ${payload?.key?.key_id || keyId}.`);
        setSecretReveal({ mode: "create", keyId: payload?.key?.key_id || keyId, secret: payload?.secret || "", cutoverAt: null, oldKeyId: null });
        addToast(`Key ${payload?.key?.key_id || keyId} created`, { tone: "emerald" });
        await refreshKeyInventory();
      } catch (err) {
        setKeyActionError(String(err));
      } finally {
        setCreateBusy(false);
      }
    },
    [createForm, hasManageKey, fetchHeaders, refreshKeyInventory, addToast]
  );

  const handleLogout = useCallback(() => {
    if (auth?.refresh_token) {
      fetch(`${API_BASE}/v1/auth/logout`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ refresh_token: auth.refresh_token }),
      }).catch(() => {});
    }
    setAuth(null);
  }, [auth]);

  const patchKeyStatus = useCallback(
    async (keyId, status) => {
      if (!hasManageKey) { setKeyActionError("Manage-scope API key required."); return; }
      const token = `${status}:${keyId}`;
      setBusyToken(token, true); setKeyActionError(""); setKeyActionInfo("");
      try {
        const response = await fetch(`${API_BASE}/v1/admin/keys/${encodeURIComponent(keyId)}`, {
          method: "PATCH",
          headers: { ...fetchHeaders, "content-type": "application/json" },
          body: JSON.stringify({ status }),
        });
        if (!response.ok) throw new Error(await getApiError(response, `Update failed: HTTP ${response.status}`));
        await response.json();
        setKeyActionInfo(`Key ${keyId} status set to ${status}.`);
        await refreshKeyInventory();
      } catch (err) {
        setKeyActionError(String(err));
      } finally {
        setBusyToken(token, false);
      }
    },
    [hasManageKey, fetchHeaders, refreshKeyInventory, setBusyToken]
  );

  const handleRotateKey = useCallback(
    async (keyId) => {
      if (!hasManageKey) { setKeyActionError("Manage-scope API key required."); return; }
      const token = `rotate:${keyId}`;
      setBusyToken(token, true); setKeyActionError(""); setKeyActionInfo("");
      try {
        const response = await fetch(`${API_BASE}/v1/admin/keys/${encodeURIComponent(keyId)}/rotate`, {
          method: "POST",
          headers: { ...fetchHeaders, "content-type": "application/json" },
          body: JSON.stringify({ overlap_seconds: 900 }),
        });
        if (!response.ok) throw new Error(await getApiError(response, `Rotate failed: HTTP ${response.status}`));
        const payload = await response.json();
        const newKeyId = payload?.new_key?.key_id || "unknown";
        const oldKeyId = payload?.old_key?.key_id || keyId;
        setSecretReveal({ mode: "rotate", keyId: newKeyId, secret: payload?.new_secret || "", cutoverAt: payload?.cutover_at || null, oldKeyId });
        setKeyActionInfo(`Rotated key ${oldKeyId} → ${newKeyId}.`);
        addToast(`Key rotated: ${oldKeyId} → ${newKeyId}`, { tone: "amber" });
        await refreshKeyInventory();
      } catch (err) {
        setKeyActionError(String(err));
      } finally {
        setBusyToken(token, false);
      }
    },
    [hasManageKey, fetchHeaders, refreshKeyInventory, setBusyToken, addToast]
  );

  const handleDisableKey = useCallback((keyId) => patchKeyStatus(keyId, "disabled"), [patchKeyStatus]);
  const handleRetireKey = useCallback((keyId) => patchKeyStatus(keyId, "retired"), [patchKeyStatus]);

  const trafficData = useMemo(
    () =>
      stats.timeseries.map((point) => ({
        time: point.bucket?.slice(11, 16) || "--:--",
        traffic: point.traffic || 0,
        blocked: point.blocked || 0,
        avg_score: point.avg_score || 0,
      })),
    [stats.timeseries]
  );

  const reasonData = useMemo(
    () =>
      stats.reason_breakdown.map((entry) => ({
        reason: (entry.reason || "unknown").replaceAll("_", " "),
        count: entry.count || 0,
      })),
    [stats.reason_breakdown]
  );

  const riskBandData = useMemo(
    () => [
      { name: "critical", count: stats.risk_bands?.critical || 0, color: "#ef4444" },
      { name: "high", count: stats.risk_bands?.high || 0, color: "#f59e0b" },
      { name: "medium", count: stats.risk_bands?.medium || 0, color: "#06b6d4" },
      { name: "low", count: stats.risk_bands?.low || 0, color: "#10b981" },
    ],
    [stats.risk_bands]
  );

  const keyMetrics = useMemo(() => {
    const keys = Array.isArray(keyInventory.keys) ? keyInventory.keys : [];
    const active = keys.filter((k) => String(k?.status || "").toLowerCase() === "active").length;
    const rotationDue = keys.filter((k) => k?.rotation_due === true).length;
    const expired = keys.filter((k) => typeof k?.expires_in_seconds === "number" && Number(k.expires_in_seconds) <= 0).length;
    return { total: keys.length, active, rotationDue, expired };
  }, [keyInventory.keys]);

  const blockedRatio =
    stats.total_requests > 0
      ? ((stats.blocked_count / stats.total_requests) * 100).toFixed(1)
      : "0.0";
  const challengeIssued = Number(stats.challenge_stats?.issued || 0);
  const challengeSolved = Number(stats.challenge_stats?.solved || 0);
  const challengeSolveRate =
    challengeIssued > 0 ? ((challengeSolved / challengeIssued) * 100).toFixed(1) : "0.0";

  // Sparkline data derived from timeseries
  const trafficSparkData = useMemo(
    () => stats.timeseries.map((p) => p.traffic || 0),
    [stats.timeseries]
  );
  const blockedSparkData = useMemo(
    () => stats.timeseries.map((p) => p.blocked || 0),
    [stats.timeseries]
  );
  const scoreSparkData = useMemo(
    () => stats.timeseries.map((p) => p.avg_score || 0),
    [stats.timeseries]
  );

  const TOOLTIP_STYLE = {
    contentStyle: { 
      backgroundColor: "#020617", 
      border: "1px solid #1f2937", 
      color: "#d1fae5",
      padding: "5px 8px",
      borderRadius: "6px",
      fontSize: "12px",
      lineHeight: "1"
    },
    labelStyle: { color: "#94a3b8", marginBottom: "3px", fontWeight: "600" },
    itemStyle: { padding: "0" },
    cursor: false,
  };

  return (
    <div className="min-h-screen text-emerald-100">
      <div className="bg-mesh" />
      
      {!auth ? (
        <LoginPage onLogin={setAuth} />
      ) : (
        <>
      {/* --- Sticky Navbar --- */}
      <nav className="sticky top-0 z-50 border-b border-slate-700/80 bg-slate-950/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-screen-2xl items-center justify-between px-4 py-3 md:px-10">
          <div className="flex items-center gap-3">
            <OculusLogo />
            <div>
              <p className="font-mono text-[10px] uppercase tracking-[0.3em] text-emerald-400/70">
                Oculus Control Plane
              </p>
              <h1 className="font-display text-lg font-semibold text-emerald-300 leading-tight">
                Advanced Bot Defense
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {/* Command palette hint */}
            <button
              onClick={() => setPaletteOpen(true)}
              className="hidden items-center gap-1.5 rounded-lg border border-slate-700/60 bg-slate-800/50 px-2.5 py-1 text-xs text-slate-400 transition hover:border-slate-600 hover:text-slate-300 sm:flex"
            >
              <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="currentColor">
                <path fillRule="evenodd" d="M9 3.5a5.5 5.5 0 100 11 5.5 5.5 0 000-11zM2 9a7 7 0 1112.452 4.391l3.328 3.329a.75.75 0 11-1.06 1.06l-3.329-3.328A7 7 0 012 9z" clipRule="evenodd" />
              </svg>
              <span>Search</span>
              <kbd className="rounded border border-slate-600/50 bg-slate-900/60 px-1 py-0.5 font-mono text-[10px]">
                ⌘K
              </kbd>
            </button>

            <RefreshRing tickMs={tickMs} totalMs={POLL_INTERVAL} />

            {/* Live / Error status */}
            <span className="flex items-center gap-1.5 text-xs">
              {error ? (
                <>
                  <span className="h-2 w-2 rounded-full bg-red-400 live-dot" />
                  <span className="hidden text-red-400 sm:block">Error</span>
                </>
              ) : loading ? (
                <>
                  <span className="h-2 w-2 rounded-full bg-amber-400 live-dot" />
                  <span className="hidden text-amber-400 sm:block">Syncing</span>
                </>
              ) : (
                <>
                  <span className="h-2 w-2 rounded-full bg-emerald-400 live-dot" />
                  <span className="hidden text-emerald-400 sm:block">Live</span>
                </>
              )}
            </span>

            <div className="hidden h-6 w-px bg-slate-700/50 sm:block" />

            {/* User Profile / Logout */}
            <div className="flex items-center gap-3">
              <div className="hidden text-right sm:block">
                <div className="text-xs font-medium text-slate-200">{auth?.username || ""}</div>
                <div className="text-[10px] text-emerald-400 capitalize">{auth?.role || ""}</div>
              </div>
              <button
                onClick={handleLogout}
                className="flex h-8 w-8 items-center justify-center rounded-full bg-slate-800/80 text-slate-400 ring-1 ring-slate-700/50 transition hover:bg-slate-700 hover:text-red-400"
                title="Sign Out"
              >
                <svg className="h-4 w-4 ml-0.5" viewBox="0 0 20 20" fill="currentColor">
                  <path fillRule="evenodd" d="M3 4.25A2.25 2.25 0 015.25 2h5.5A2.25 2.25 0 0113 4.25v2a.75.75 0 01-1.5 0v-2a.75.75 0 00-.75-.75h-5.5a.75.75 0 00-.75.75v11.5c0 .414.336.75.75.75h5.5a.75.75 0 00.75-.75v-2a.75.75 0 011.5 0v2A2.25 2.25 0 0110.75 18h-5.5A2.25 2.25 0 013 15.75V4.25z" clipRule="evenodd" />
                  <path fillRule="evenodd" d="M19 10a.75.75 0 00-.75-.75H8.704l1.048-1.048a.75.75 0 10-1.06-1.06l-2.25 2.25a.75.75 0 000 1.06l2.25 2.25a.75.75 0 101.06-1.06l-1.048-1.048h9.546A.75.75 0 0019 10z" clipRule="evenodd" />
                </svg>
              </button>
            </div>
          </div>
        </div>

        {/* Tab bar */}
        <div className="relative mx-auto flex max-w-screen-2xl overflow-x-auto px-4 md:px-10">
          {TABS.map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex flex-shrink-0 items-center gap-1.5 border-b-2 px-4 py-2.5 text-sm font-medium transition-all duration-200 ${activeTab === tab.id
                  ? "border-emerald-400 text-emerald-300"
                  : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
            >
              <span className={`transition-opacity ${activeTab === tab.id ? "opacity-100" : "opacity-50"}`}>
                {TAB_ICONS[tab.id]}
              </span>
              {tab.label}
            </button>
          ))}
        </div>
      </nav>

      <main className="mx-auto max-w-screen-2xl px-4 py-6 md:px-10">
        {error && (
          <section className="mb-6 rounded-lg border border-red-500/40 bg-red-950/40 px-4 py-3 text-sm text-red-200">
            {error}
          </section>
        )}

        {/* --- Tab content with animated transitions --- */}
        <div key={activeTab} className="tab-content-enter">

          {/* --- OVERVIEW TAB --- */}
          {activeTab === "overview" && (
            <div className="space-y-6">
              {/* Row 1: Core stats */}
              <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
                <div className="stagger-1">
                  <StatsCard
                    title="Total Requests"
                    value={stats.total_requests.toLocaleString()}
                    subtitle="All verification requests"
                    tone="emerald"
                    sparkData={trafficSparkData}
                    prevValue={prevStats?.total_requests}
                  />
                </div>
                <div className="stagger-2">
                  <StatsCard
                    title="Blocked"
                    value={stats.blocked_count.toLocaleString()}
                    subtitle={`${blockedRatio}% block rate`}
                    tone="red"
                    sparkData={blockedSparkData}
                    prevValue={prevStats?.blocked_count}
                    invertTrend
                  />
                </div>
                <div className="stagger-3">
                  <StatsCard
                    title="Avg Threat Score"
                    value={Number(stats.avg_threat_score).toFixed(3)}
                    subtitle="0 = highest risk"
                    tone="cyan"
                    sparkData={scoreSparkData}
                    prevValue={prevStats?.avg_threat_score}
                  />
                </div>
                <div className="stagger-4">
                  <StatsCard
                    title="Avg Confidence"
                    value={Number(stats.avg_confidence).toFixed(3)}
                    subtitle="Model certainty"
                    tone="amber"
                    prevValue={prevStats?.avg_confidence}
                  />
                </div>
              </section>

              {/* Row 2: Policy counts */}
              <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
                <StatsCard title="Policy Allow" value={stats.policy_counts?.allow || 0} subtitle="Requests passed" tone="emerald" />
                <StatsCard title="Policy Challenge" value={stats.policy_counts?.challenge || 0} subtitle="Additional proof required" tone="amber" />
                <StatsCard title="Policy Block" value={stats.policy_counts?.block || 0} subtitle="Hard denied requests" tone="red" />
                <StatsCard
                  title="Challenge Solve Rate"
                  value={`${challengeSolveRate}%`}
                  subtitle={`${challengeSolved}/${challengeIssued} solved`}
                  tone="cyan"
                />
              </section>

              {/* Row 3: System health */}
              <SystemHealthPanel externalData={dashboardData.health} />

              {/* Row 4: Threat Map */}
              <ThreatMap recentLogs={stats.recent_logs} />

              {/* Row 5: Traffic chart + Risk bands */}
              <section className="grid gap-6 xl:grid-cols-3">
                <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70 xl:col-span-2">
                  <h2 className="mb-4 font-display text-lg text-emerald-300">Traffic, Blocked & Avg Score</h2>
                  <div className="h-72 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={trafficData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                        <XAxis dataKey="time" stroke="#94a3b8" />
                        <YAxis yAxisId="count" stroke="#94a3b8" allowDecimals={false} />
                        <YAxis yAxisId="score" orientation="right" stroke="#60a5fa" domain={[0, 1]} />
                        <Tooltip {...TOOLTIP_STYLE} />
                        <Legend />
                        <Line yAxisId="count" type="monotone" dataKey="traffic" stroke="#34d399" strokeWidth={2} dot={false} />
                        <Line yAxisId="count" type="monotone" dataKey="blocked" stroke="#f87171" strokeWidth={2} dot={false} />
                        <Line yAxisId="score" type="monotone" dataKey="avg_score" stroke="#60a5fa" strokeWidth={2} dot={false} />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
                  <h2 className="mb-4 font-display text-lg text-emerald-300">Risk Band Distribution</h2>
                  <div className="h-72 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={riskBandData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                        <XAxis dataKey="name" stroke="#94a3b8" />
                        <YAxis allowDecimals={false} stroke="#94a3b8" />
                        <Tooltip {...TOOLTIP_STYLE} />
                        <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                          {riskBandData.map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </section>

              {/* Row 6: Top Detection Reasons */}
              <section className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
                <h2 className="mb-4 font-display text-lg text-emerald-300">Top Detection Reasons</h2>
                <div className="h-72 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={reasonData} layout="vertical" margin={{ left: 36, right: 12 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                      <XAxis type="number" allowDecimals={false} stroke="#94a3b8" />
                      <YAxis dataKey="reason" type="category" width={190} stroke="#94a3b8" />
                      <Tooltip {...TOOLTIP_STYLE} />
                      <Bar dataKey="count" fill="#34d399" radius={[0, 6, 6, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </section>
            </div>
          )}

          {/* --- THREATS TAB --- */}
          {activeTab === "threats" && (
            <div className="space-y-6">
              <section className="grid gap-6 xl:grid-cols-2">
                <ChallengeFunnelPanel challengeStats={stats.challenge_stats} />
                <TopIPsPanel externalData={dashboardData.top_ips} />
              </section>
              <section>
                <RequestTable rows={stats.recent_logs} />
              </section>
            </div>
          )}

          {/* --- POLICIES TAB --- */}
          {activeTab === "policies" && (
            <div className="space-y-6">
              <SecurityPolicyPanel externalData={dashboardData.policies} refreshSync={fetchDashboardSync} fetchHeaders={fetchHeaders} />
            </div>
          )}

          {/* --- KEYS TAB --- */}
          {activeTab === "keys" && (
            <div className="space-y-6">
              {/* Key inventory metrics */}
              <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
                <StatsCard
                  title="Admin Keys"
                  value={keyMetrics.total}
                  subtitle={keyInventoryLoading ? "Loading…" : "Configured admin credentials"}
                  tone="emerald"
                />
                <StatsCard title="Active Keys" value={keyMetrics.active} subtitle="Status = active" tone="cyan" />
                <StatsCard
                  title="Rotation Due"
                  value={keyMetrics.rotationDue}
                  subtitle="≤ 14 day expiry window"
                  tone={keyMetrics.rotationDue > 0 ? "amber" : "emerald"}
                />
                <StatsCard
                  title="Expired Keys"
                  value={keyMetrics.expired}
                  subtitle="Must be retired immediately"
                  tone={keyMetrics.expired > 0 ? "red" : "emerald"}
                />
              </section>

              <AdminKeysTable
                now={keyInventory.now}
                keys={keyInventory.keys}
                loading={keyInventoryLoading}
                error={keyInventoryError}
                manageEnabled={hasManageKey}
                onRotate={handleRotateKey}
                onDisable={handleDisableKey}
                onRetire={handleRetireKey}
                isActionBusy={isActionBusy}
                fetchHeaders={fetchHeaders}
              />

              {/* Create Admin Key form */}
              <section className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
                <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                  <h2 className="font-display text-lg text-emerald-300">Create Admin Key</h2>
                  <p className="text-xs uppercase tracking-wider text-slate-400">Scope: manage_policy required</p>
                </div>

                {!hasManageKey && (
                  <div className="mb-4 rounded-md border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">
                    Set <code>VITE_ADMIN_MANAGE_API_KEY</code> to enable lifecycle actions.
                  </div>
                )}
                {keyActionError && (
                  <div className="mb-4 rounded-md border border-red-500/30 bg-red-950/40 px-3 py-2 text-sm text-red-200">
                    {keyActionError}
                  </div>
                )}
                {keyActionInfo && (
                  <div className="mb-4 rounded-md border border-emerald-500/30 bg-emerald-950/30 px-3 py-2 text-sm text-emerald-200">
                    {keyActionInfo}
                  </div>
                )}

                <form className="grid gap-3 md:grid-cols-2 xl:grid-cols-3" onSubmit={handleCreateKey}>
                  {[
                    { name: "key_id", label: "Key ID", placeholder: "ops_manage_rot_01", required: true },
                    { name: "scopes", label: "Scopes (comma/space)", placeholder: "read_stats manage_policy", required: true },
                  ].map(({ name, label, placeholder, required }) => (
                    <label key={name} className="text-sm text-slate-300">
                      {label}
                      <input
                        className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
                        name={name}
                        value={createForm[name]}
                        onChange={handleCreateFormChange}
                        placeholder={placeholder}
                        required={required}
                      />
                    </label>
                  ))}

                  <label className="text-sm text-slate-300">
                    Status
                    <select
                      className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
                      name="status"
                      value={createForm.status}
                      onChange={handleCreateFormChange}
                    >
                      <option value="active">active</option>
                      <option value="disabled">disabled</option>
                      <option value="retired">retired</option>
                    </select>
                  </label>

                  <label className="text-sm text-slate-300">
                    Description
                    <input
                      className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
                      name="description"
                      value={createForm.description}
                      onChange={handleCreateFormChange}
                      placeholder="Operations key for SRE automation"
                    />
                  </label>

                  <label className="text-sm text-slate-300">
                    Not Before (local)
                    <input
                      className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
                      type="datetime-local"
                      name="not_before"
                      value={createForm.not_before}
                      onChange={handleCreateFormChange}
                    />
                  </label>

                  <label className="text-sm text-slate-300">
                    Not After (local)
                    <input
                      className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
                      type="datetime-local"
                      name="not_after"
                      value={createForm.not_after}
                      onChange={handleCreateFormChange}
                    />
                  </label>

                  <label className="text-sm text-slate-300 md:col-span-2 xl:col-span-3">
                    Custom Secret (optional, min 16 chars)
                    <input
                      className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 font-mono text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
                      name="secret"
                      value={createForm.secret}
                      onChange={handleCreateFormChange}
                      placeholder="Leave empty to auto-generate"
                    />
                  </label>

                  <div className="md:col-span-2 xl:col-span-3">
                    <button
                      type="submit"
                      disabled={createBusy || !hasManageKey}
                      className="rounded-md border border-emerald-500/40 bg-emerald-900/30 px-4 py-2 text-sm font-semibold text-emerald-200 transition hover:bg-emerald-900/50 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {createBusy ? "Creating…" : "Create Key"}
                    </button>
                  </div>
                </form>

                {secretReveal && (
                  <div className="mt-4 rounded-md border border-amber-500/40 bg-amber-950/20 p-3">
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-semibold text-amber-200">
                        {secretReveal.mode === "rotate"
                          ? `Rotation complete: ${secretReveal.oldKeyId} → ${secretReveal.keyId}`
                          : `New key created: ${secretReveal.keyId}`}
                      </p>
                      <button
                        type="button"
                        onClick={() => setSecretReveal(null)}
                        className="rounded border border-slate-500/40 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800/50"
                      >
                        Hide
                      </button>
                    </div>
                    <p className="text-xs text-amber-200/90">One-time secret visibility. Store this securely now.</p>
                    <pre className="mt-2 overflow-x-auto rounded bg-slate-950/80 p-3 font-mono text-xs text-emerald-200">
                      {secretReveal.secret}
                    </pre>
                    {secretReveal.cutoverAt && (
                      <p className="mt-2 text-xs text-slate-300">
                        Cutover at: {new Date(secretReveal.cutoverAt).toISOString()}
                      </p>
                    )}
                  </div>
                )}
              </section>

              <section>
                <PresetSigningPanel />
              </section>
            </div>
          )}

          {/* --- AUDIT TAB --- */}
          {activeTab === "audit" && (
            <div className="space-y-6">
              <AuditEventsPanel externalData={dashboardData.audit} />
            </div>
          )}

          {/* --- POSTURE TAB --- */}
          {activeTab === "posture" && (
            <div className="space-y-6">
              <SecurityPosturePanel externalData={dashboardData.posture} />
            </div>
          )}

          {/* --- SETTINGS TAB --- */}
          {activeTab === "settings" && (
            <div className="space-y-6">
              <WebhookSettingsPanel
                fetchHeaders={fetchHeaders}
                externalData={dashboardData.webhook}
                addToast={addToast}
              />
              <CaptchaSettingsPanel
                fetchHeaders={fetchHeaders}
                externalData={dashboardData.captcha}
                addToast={addToast}
              />
            </div>
          )}

        </div>
      </main>

      {/* --- Footer --- */}
      <footer className="border-t border-slate-800/60 bg-slate-950/50">
        <div className="mx-auto flex max-w-screen-2xl flex-wrap items-center justify-between gap-3 px-4 py-4 md:px-10">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <OculusLogo />
            <span>Oculus Bot Defense</span>
            <span className="rounded-full border border-slate-700/60 bg-slate-800/40 px-2 py-0.5 text-[10px]">
              v1.0.0
            </span>
          </div>
          <div className="flex items-center gap-4 text-xs text-slate-600">
            <button
              onClick={() => setPaletteOpen(true)}
              className="transition hover:text-slate-400"
            >
              Command Palette (⌘K)
            </button>
            <span>•</span>
            <span>Polling every {POLL_INTERVAL / 1000}s</span>
            <span>•</span>
            <span>{new Date().getFullYear()}</span>
          </div>
        </div>
      </footer>
      </>
      )}

      {/* --- Global overlays --- */}
      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onExecute={handlePaletteExecute}
      />
    </div>
  );
}
