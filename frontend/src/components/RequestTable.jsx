import { Fragment, useCallback, useMemo, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_MANAGE_API_KEY = import.meta.env.VITE_ADMIN_MANAGE_API_KEY || "";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";

const RISK_STYLES = {
  critical: "text-red-300 bg-red-900/30 border-red-500/40",
  high: "text-amber-300 bg-amber-900/30 border-amber-500/40",
  medium: "text-cyan-300 bg-cyan-900/30 border-cyan-500/40",
  low: "text-emerald-300 bg-emerald-900/30 border-emerald-500/40",
};

const ACTION_STYLES = {
  block: "text-red-300 bg-red-900/20 border-red-500/30",
  challenge: "text-amber-200 bg-amber-900/20 border-amber-500/30",
  allow: "text-emerald-200 bg-emerald-900/20 border-emerald-500/30",
};

function RiskBadge({ tier }) {
  const cls = RISK_STYLES[String(tier || "low").toLowerCase()] || RISK_STYLES.low;
  return (
    <span className={`inline-block rounded-full border px-2 py-0.5 text-xs font-medium ${cls}`}>
      {tier}
    </span>
  );
}

function ActionBadge({ action }) {
  const normalised = String(action || "allow").toLowerCase();
  const cls = ACTION_STYLES[normalised] || ACTION_STYLES.allow;
  return (
    <span className={`inline-block rounded-full border px-2 py-0.5 text-xs font-medium ${cls}`}>
      {action}
    </span>
  );
}

function formatTs(value) {
  if (!value) return "–";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

function parseSignals(row) {
  // signal_breakdown might come from the backend; for now parse from the row if available
  if (row._signals && Array.isArray(row._signals)) return row._signals;
  return [];
}

export default function RequestTable({ rows = [] }) {
  const [sortKey, setSortKey] = useState("created_at");
  const [sortDir, setSortDir] = useState("desc");
  const [expandedId, setExpandedId] = useState(null);
  const [blockBusy, setBlockBusy] = useState({});
  const [blockInfo, setBlockInfo] = useState("");
  const [copied, setCopied] = useState("");

  const key = ADMIN_MANAGE_API_KEY || ADMIN_API_KEY;
  const headers = key ? { "x-api-key": key } : {};

  const handleSort = useCallback(
    (col) => {
      if (sortKey === col) {
        setSortDir((d) => (d === "asc" ? "desc" : "asc"));
      } else {
        setSortKey(col);
        setSortDir("desc");
      }
    },
    [sortKey]
  );

  const sortedRows = useMemo(() => {
    const arr = [...rows];
    arr.sort((a, b) => {
      let av = a[sortKey];
      let bv = b[sortKey];
      if (sortKey === "created_at") {
        av = new Date(av).getTime();
        bv = new Date(bv).getTime();
      }
      if (av < bv) return sortDir === "asc" ? -1 : 1;
      if (av > bv) return sortDir === "asc" ? 1 : -1;
      return 0;
    });
    return arr;
  }, [rows, sortKey, sortDir]);

  const handleCopy = useCallback(async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(text);
      setTimeout(() => setCopied(""), 1500);
    } catch {
      // fallback
    }
  }, []);

  const handleBlockIP = useCallback(
    async (ip) => {
      if (!key) {
        setBlockInfo("Manage API key required to block IPs.");
        return;
      }
      setBlockBusy((prev) => ({ ...prev, [ip]: true }));
      setBlockInfo("");
      try {
        const res = await fetch(`${API_BASE}/v1/security/policies`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({
            policy_type: "ip_cidr",
            value: ip.includes("/") ? ip : `${ip}/32`,
            action: "block",
            status: "active",
            description: `Blocked from Request Log at ${new Date().toISOString()}`,
          }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        setBlockInfo(`Blocked ${ip}.`);
      } catch (err) {
        setBlockInfo(`Error blocking ${ip}: ${String(err)}`);
      } finally {
        setBlockBusy((prev) => {
          const n = { ...prev };
          delete n[ip];
          return n;
        });
      }
    },
    [key, headers]
  );

  const handleExportCSV = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/v1/stats/export?limit=500`, { headers });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `oculus-logs-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      setBlockInfo(`Export failed: ${String(err)}`);
    }
  }, [headers]);

  const SortIcon = ({ col }) => {
    if (sortKey !== col) return <span className="ml-0.5 opacity-30">↕</span>;
    return <span className="ml-0.5 text-emerald-400">{sortDir === "asc" ? "↑" : "↓"}</span>;
  };

  const Th = ({ col, children, cls = "" }) => (
    <th
      className={`cursor-pointer select-none pb-3 pr-3 text-left text-xs uppercase tracking-wider text-slate-400 hover:text-emerald-300 transition ${cls}`}
      onClick={() => handleSort(col)}
    >
      {children}
      <SortIcon col={col} />
    </th>
  );

  return (
    <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-display text-lg text-emerald-300">
          Recent Requests
          {rows.length > 0 && (
            <span className="ml-2 rounded-full border border-slate-600/40 bg-slate-800/40 px-2 py-0.5 text-xs text-slate-400">
              {rows.length}
            </span>
          )}
        </h2>
        <button
          onClick={handleExportCSV}
          className="flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-900/20 px-3 py-1.5 text-xs text-emerald-200 transition hover:bg-emerald-900/40"
        >
          ↓ Export CSV
        </button>
      </div>

      {blockInfo && (
        <div className="mb-3 rounded border border-teal-500/30 bg-teal-950/20 px-3 py-1.5 text-xs text-teal-200">
          {blockInfo}
        </div>
      )}

      {rows.length === 0 ? (
        <p className="py-8 text-center text-sm text-slate-500">No recent requests</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[800px] text-sm">
            <thead>
              <tr className="border-b border-slate-700">
                <Th col="created_at">Time</Th>
                <Th col="ip">IP</Th>
                <Th col="score">Score</Th>
                <Th col="risk_tier">Risk</Th>
                <Th col="policy_decision">Decision</Th>
                <Th col="reason">Reason</Th>
                <th className="pb-3 pr-3 text-left text-xs uppercase tracking-wider text-slate-400">Actions</th>
              </tr>
            </thead>
            <tbody>
              {sortedRows.map((row) => {
                const isExpanded = expandedId === row.id;
                const score = Number(row.score);
                const scoreColor =
                  score < 0.25
                    ? "text-red-300"
                    : score < 0.5
                      ? "text-amber-300"
                      : score < 0.7
                        ? "text-cyan-300"
                        : "text-emerald-300";

                return (
                  <Fragment key={row.id}>
                    <tr
                      className={`border-b border-slate-800/40 transition ${isExpanded ? "bg-slate-800/30" : "hover:bg-slate-800/20"
                        }`}
                    >
                      <td className="py-2 pr-3 font-mono text-xs text-slate-400">
                        {formatTs(row.created_at)}
                      </td>
                      <td className="py-2 pr-3 font-mono text-xs text-slate-200">
                        {row.ip}
                      </td>
                      <td className={`py-2 pr-3 font-semibold tabular-nums ${scoreColor}`}>
                        {score.toFixed(3)}
                      </td>
                      <td className="py-2 pr-3">
                        <RiskBadge tier={row.risk_tier} />
                      </td>
                      <td className="py-2 pr-3">
                        <ActionBadge action={row.policy_decision || row.action} />
                      </td>
                      <td className="py-2 pr-3 text-xs text-slate-300">
                        {(row.reason || "").replaceAll("_", " ")}
                      </td>
                      <td className="py-2">
                        <div className="flex items-center gap-1">
                          <button
                            onClick={() => setExpandedId(isExpanded ? null : row.id)}
                            className="rounded border border-slate-600/40 px-2 py-0.5 text-xs text-slate-400 transition hover:border-slate-400/60 hover:text-slate-200"
                          >
                            {isExpanded ? "▲" : "▼"}
                          </button>
                          <button
                            onClick={() => handleBlockIP(row.ip)}
                            disabled={blockBusy[row.ip]}
                            className="rounded border border-red-500/30 bg-red-950/20 px-2 py-0.5 text-xs text-red-300 transition hover:bg-red-900/30 disabled:opacity-40"
                          >
                            {blockBusy[row.ip] ? "…" : "Block"}
                          </button>
                        </div>
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="border-b border-slate-800/40 bg-slate-800/20">
                        <td colSpan={7} className="px-4 pb-4 pt-2">
                          <div className="grid gap-3 text-xs sm:grid-cols-2 xl:grid-cols-3">
                            <DetailItem label="ID" value={String(row.id)} />
                            <DetailItem label="Is Bot" value={row.is_bot ? "Yes" : "No"} color={row.is_bot ? "text-red-300" : "text-emerald-300"} />
                            <DetailItem label="Confidence" value={Number(row.confidence).toFixed(3)} />
                            <DetailItem label="Challenge Outcome" value={row.challenge_outcome || "–"} />
                            <DetailItem label="Reputation Penalty" value={Number(row.reputation_penalty || 0).toFixed(3)} />
                            <DetailItem label="Session ID" value={row.session_id || "–"} mono />
                            <div className="sm:col-span-2 xl:col-span-3">
                              <p className="mb-1 uppercase tracking-wider text-slate-500">Fingerprint Hash</p>
                              <div className="flex items-center gap-2">
                                <code className="rounded bg-slate-950/60 px-2 py-1 font-mono text-emerald-200 break-all">
                                  {row.fingerprint_hash || "–"}
                                </code>
                                {row.fingerprint_hash && (
                                  <button
                                    onClick={() => handleCopy(row.fingerprint_hash)}
                                    className="flex-shrink-0 rounded border border-slate-600/40 px-2 py-0.5 text-slate-400 transition hover:text-slate-200"
                                  >
                                    {copied === row.fingerprint_hash ? "✓" : "Copy"}
                                  </button>
                                )}
                              </div>
                            </div>
                            <DetailItem label="Created At" value={formatTs(row.created_at)} />
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function DetailItem({ label, value, mono = false, color = "text-slate-200" }) {
  return (
    <div>
      <p className="text-[11px] uppercase tracking-wider text-slate-500">{label}</p>
      <p className={`mt-0.5 ${mono ? "font-mono text-[11px]" : ""} ${color}`}>{value}</p>
    </div>
  );
}