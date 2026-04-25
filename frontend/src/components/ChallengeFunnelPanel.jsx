import { useCallback, useEffect, useMemo, useState } from "react";
import {
    Bar,
    BarChart,
    CartesianGrid,
    Cell,
    ResponsiveContainer,
    Tooltip,
    XAxis,
    YAxis,
} from "recharts";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";
const ADMIN_MANAGE_API_KEY = import.meta.env.VITE_ADMIN_MANAGE_API_KEY || "";

export default function ChallengeFunnelPanel({ challengeStats }) {
    const funnelData = useMemo(() => {
        const issued = Number(challengeStats?.issued || 0);
        const solved = Number(challengeStats?.solved || 0);
        const expired = Number(challengeStats?.expired || 0);
        const failed = Number(challengeStats?.failed || 0);
        return [
            { label: "Issued", count: issued, color: "#22d3ee" },
            { label: "Solved", count: solved, color: "#34d399" },
            { label: "Expired", count: expired, color: "#fbbf24" },
            { label: "Failed", count: failed, color: "#f87171" },
        ];
    }, [challengeStats]);

    const total = funnelData[0]?.count || 0;

    return (
        <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-lg text-emerald-300">Challenge Funnel</h2>
                {total > 0 && (
                    <span className="rounded-full border border-cyan-500/30 bg-cyan-900/20 px-2 py-0.5 text-xs text-cyan-300">
                        {total.toLocaleString()} issued
                    </span>
                )}
            </div>

            {total === 0 ? (
                <div className="flex h-44 items-center justify-center text-sm text-slate-500">
                    No challenge data yet
                </div>
            ) : (
                <>
                    <div className="h-44 w-full">
                        <ResponsiveContainer width="100%" height="100%">
                            <BarChart data={funnelData} margin={{ top: 4, right: 8, left: 4, bottom: 4 }}>
                                <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                                <XAxis dataKey="label" stroke="#94a3b8" tick={{ fontSize: 12 }} />
                                <YAxis allowDecimals={false} stroke="#94a3b8" tick={{ fontSize: 12 }} />
                                <Tooltip
                                    contentStyle={{
                                        backgroundColor: "#020617",
                                        border: "1px solid #1f2937",
                                        color: "#d1fae5",
                                        padding: "4px 8px",
                                        borderRadius: "6px",
                                        fontSize: "12px",
                                    }}
                                    labelStyle={{ color: "#94a3b8", marginBottom: "2px" }}
                                    itemStyle={{ padding: "0" }}
                                    cursor={false}
                                />
                                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                                    {funnelData.map((entry) => (
                                        <Cell key={entry.label} fill={entry.color} />
                                    ))}
                                </Bar>
                            </BarChart>
                        </ResponsiveContainer>
                    </div>

                    <div className="mt-3 grid grid-cols-4 gap-2 text-center">
                        {funnelData.map((entry) => (
                            <div key={entry.label} className="space-y-0.5">
                                <p className="text-lg font-semibold" style={{ color: entry.color }}>
                                    {entry.count.toLocaleString()}
                                </p>
                                <p className="text-xs text-slate-400">{entry.label}</p>
                                {total > 0 && (
                                    <p className="text-xs text-slate-500">
                                        {((entry.count / total) * 100).toFixed(1)}%
                                    </p>
                                )}
                            </div>
                        ))}
                    </div>
                </>
            )}
        </div>
    );
}
