import { useCallback, useEffect, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";
const ADMIN_MANAGE_API_KEY = import.meta.env.VITE_ADMIN_MANAGE_API_KEY || "";

const RISK_STYLES = {
    critical: "text-red-300 bg-red-900/30 border-red-500/40",
    high: "text-amber-300 bg-amber-900/30 border-amber-500/40",
    medium: "text-cyan-300 bg-cyan-900/30 border-cyan-500/40",
    low: "text-emerald-300 bg-emerald-900/30 border-emerald-500/40",
};

function RiskBadge({ tier }) {
    const cls = RISK_STYLES[tier] || RISK_STYLES.low;
    return (
        <span className={`inline-block rounded-full border px-2 py-0.5 text-xs font-medium ${cls}`}>
            {tier}
        </span>
    );
}

function BlockBar({ blockRatePct }) {
    const pct = Math.min(100, Math.max(0, blockRatePct));
    const color =
        pct >= 80 ? "#ef4444" : pct >= 50 ? "#f59e0b" : pct >= 20 ? "#22d3ee" : "#34d399";
    return (
        <div className="flex items-center gap-2">
            <div className="h-1.5 w-20 overflow-hidden rounded-full bg-slate-700">
                <div
                    className="h-full rounded-full transition-all"
                    style={{ width: `${pct}%`, backgroundColor: color }}
                />
            </div>
            <span className="text-xs tabular-nums text-slate-300">{pct.toFixed(1)}%</span>
        </div>
    );
}

export default function TopIPsPanel({ externalData }) {
    const topIPs = Array.isArray(externalData) ? externalData : [];
    const [blockBusy, setBlockBusy] = useState({});
    const [blockInfo, setBlockInfo] = useState("");

    const key = ADMIN_MANAGE_API_KEY || ADMIN_API_KEY;
    const headers = key ? { "x-api-key": key } : {};

    const handleBlockIP = useCallback(
        async (ip) => {
            if (!key) return;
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
                        description: `Blocked from Top IPs panel at ${new Date().toISOString()}`,
                    }),
                });
                if (!res.ok) throw new Error(`Policy create failed: HTTP ${res.status}`);
                setBlockInfo(`Blocked ${ip}.`);
            } catch (err) {
                setBlockInfo(`Error: ${String(err)}`);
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

    return (
        <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-display text-lg text-emerald-300">Top IPs</h2>
            </div>

            {blockInfo && (
                <div className="mb-3 rounded-md border border-teal-500/30 bg-teal-950/30 px-3 py-1.5 text-xs text-teal-200">
                    {blockInfo}
                </div>
            )}

            {!topIPs || topIPs.length === 0 ? (
                <div className="flex h-32 items-center justify-center text-sm text-slate-500">
                    No data for this window
                </div>
            ) : (
                <div className="overflow-x-auto">
                    <table className="w-full min-w-[540px] text-sm">
                        <thead>
                            <tr className="border-b border-slate-700 text-left text-xs uppercase tracking-wider text-slate-400">
                                <th className="pb-2 pr-3">#</th>
                                <th className="pb-2 pr-3">IP</th>
                                <th className="pb-2 pr-3">Requests</th>
                                <th className="pb-2 pr-3">Block Rate</th>
                                <th className="pb-2 pr-3">Avg Score</th>
                                <th className="pb-2 pr-3">Risk</th>
                                <th className="pb-2 text-right"></th>
                            </tr>
                        </thead>
                        <tbody>
                            {topIPs.map((row, idx) => (
                                <tr
                                    key={row.ip}
                                    className="border-b border-slate-800/60 hover:bg-slate-800/20 transition"
                                >
                                    <td className="py-2 pr-3 text-slate-500 tabular-nums">{idx + 1}</td>
                                    <td className="py-2 pr-3 font-mono text-xs text-slate-200">{row.ip}</td>
                                    <td className="py-2 pr-3 tabular-nums text-slate-300">
                                        {row.requests.toLocaleString()}
                                        <span className="ml-1 text-xs text-red-400">
                                            {row.blocks > 0 && `(${row.blocks} blocked)`}
                                        </span>
                                    </td>
                                    <td className="py-2 pr-3">
                                        <BlockBar blockRatePct={row.block_rate_pct} />
                                    </td>
                                    <td className="py-2 pr-3 tabular-nums text-slate-300">
                                        {Number(row.avg_score).toFixed(3)}
                                    </td>
                                    <td className="py-2 pr-3">
                                        <RiskBadge tier={row.risk_tier} />
                                    </td>
                                    <td className="py-2 text-right">
                                        <button
                                            onClick={() => handleBlockIP(row.ip)}
                                            disabled={blockBusy[row.ip]}
                                            className="rounded border border-red-500/30 bg-red-950/20 px-2 py-0.5 text-xs text-red-300 transition hover:bg-red-900/30 disabled:opacity-40"
                                        >
                                            {blockBusy[row.ip] ? "…" : "Block"}
                                        </button>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}
