import { useCallback, useEffect, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";

export default function SystemHealthPanel({ externalData }) {
    const health = externalData;

    function formatUptime(seconds) {
        if (!seconds && seconds !== 0) return "–";
        const h = Math.floor(seconds / 3600);
        const m = Math.floor((seconds % 3600) / 60);
        const s = seconds % 60;
        if (h > 0) return `${h}h ${m}m`;
        if (m > 0) return `${m}m ${s}s`;
        return `${s}s`;
    }

    const statusColor = (v) => {
        if (v === "ok") return "text-emerald-300";
        if (v === "degraded" || v === "error") return "text-red-300";
        return "text-amber-300";
    };

    const statusDot = (v) => {
        if (v === "ok") return "bg-emerald-400";
        if (v === "degraded" || v === "error") return "bg-red-400";
        return "bg-amber-400";
    };

    return (
        <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
            <div className="mb-4 flex items-center justify-between gap-2">
                <h2 className="font-display text-lg text-emerald-300">System Health</h2>
                {health && (
                    <span className={`flex items-center gap-1.5 text-sm font-medium ${statusColor(health.status)}`}>
                        <span className={`h-2 w-2 rounded-full ${statusDot(health.status)}`} />
                        {health.status?.toUpperCase()}
                    </span>
                )}
            </div>

            {(!health) ? (
                <div className="flex h-20 items-center justify-center text-sm text-slate-500">
                    Checking system health…
                </div>
            ) : health ? (
                <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                    <HealthRow label="Database" value={health.db} type="status" />
                    <HealthRow label="Redis" value={health.redis} type="status" />
                    <HealthRow
                        label="Redis Latency"
                        value={
                            health.redis_latency_ms != null
                                ? `${health.redis_latency_ms} ms`
                                : "–"
                        }
                        type="metric"
                    />
                    <HealthRow
                        label="Uptime"
                        value={formatUptime(health.uptime_seconds)}
                        type="metric"
                    />
                </div>
            ) : null}
        </div>
    );
}

function HealthRow({ label, value, type }) {
    const isStatus = type === "status";
    const isOk = value === "ok";
    const isError = value === "error" || value === "degraded";

    const valueColor = isStatus
        ? isOk
            ? "text-emerald-300"
            : isError
                ? "text-red-300"
                : "text-amber-300"
        : "text-slate-200";

    return (
        <div className="rounded-lg border border-slate-700/60 bg-slate-800/30 px-3 py-2.5">
            <p className="text-xs uppercase tracking-wider text-slate-400">{label}</p>
            <div className="mt-1 flex items-center gap-1.5">
                {isStatus && (
                    <span
                        className={`h-2 w-2 flex-shrink-0 rounded-full ${isOk ? "bg-emerald-400" : isError ? "bg-red-400" : "bg-amber-400"
                            }`}
                    />
                )}
                <p className={`font-mono text-sm font-semibold ${valueColor}`}>{value}</p>
            </div>
        </div>
    );
}
