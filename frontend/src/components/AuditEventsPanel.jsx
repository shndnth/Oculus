import { useEffect, useMemo, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";
const ADMIN_MANAGE_API_KEY = import.meta.env.VITE_ADMIN_MANAGE_API_KEY || "";

function formatTimestamp(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toISOString().replace("T", " ").replace(".000Z", "Z");
}

function formatToken(value, fallback = "-") {
  if (!value) return fallback;
  return String(value).replaceAll("_", " ");
}

function outcomeClass(value) {
  switch ((value || "").toLowerCase()) {
    case "denied":
    case "blocked":
      return "text-red-300 bg-red-950/40 border-red-500/30";
    case "ok":
    case "allowed":
      return "text-emerald-200 bg-emerald-900/20 border-emerald-500/30";
    default:
      return "text-amber-200 bg-amber-900/30 border-amber-500/30";
  }
}

function summarizeDetails(details) {
  if (!details || typeof details !== "object") {
    return "-";
  }

  const entries = Object.entries(details).slice(0, 3);
  if (entries.length === 0) {
    return "-";
  }

  return entries
    .map(([key, val]) => `${key}=${String(val)}`)
    .join(" | ");
}

function detailsToSearch(details) {
  if (!details || typeof details !== "object") {
    return "";
  }

  return Object.entries(details)
    .map(([key, val]) => `${String(key)} ${String(val)}`)
    .join(" ")
    .toLowerCase();
}

function escapeCsv(value) {
  const text = String(value ?? "");
  if (text.includes("\"") || text.includes(",") || text.includes("\n") || text.includes("\r")) {
    return `"${text.replaceAll('"', '""')}"`;
  }
  return text;
}

function downloadCsv(rows) {
  if (!Array.isArray(rows) || rows.length === 0) {
    return;
  }

  const headers = ["timestamp", "event_type", "outcome", "ip", "details"];
  const lines = [headers.join(",")];

  for (const row of rows) {
    const line = [
      escapeCsv(row.ts || ""),
      escapeCsv(row.event_type || ""),
      escapeCsv(row.outcome || ""),
      escapeCsv(row.ip || ""),
      escapeCsv(JSON.stringify(row.details || {})),
    ].join(",");
    lines.push(line);
  }

  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `audit_events_${new Date().toISOString().replace(/[:.]/g, "-")}.csv`;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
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

export default function AuditEventsPanel({ externalData }) {
  const events = externalData?.events || [];
  const manageKey = ADMIN_MANAGE_API_KEY || ADMIN_API_KEY;
  const [error, setError] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("all");
  const [eventTypeFilter, setEventTypeFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");



  const eventTypeOptions = useMemo(() => {
    const unique = new Set();
    for (const event of events) {
      const token = String(event?.event_type || "").trim();
      if (token) {
        unique.add(token);
      }
    }
    return Array.from(unique).sort();
  }, [events]);

  const filteredEvents = useMemo(() => {
    const normalizedSearch = searchQuery.trim().toLowerCase();

    return events.filter((event) => {
      const outcome = String(event?.outcome || "").toLowerCase();
      const eventType = String(event?.event_type || "");
      const ip = String(event?.ip || "");

      if (outcomeFilter !== "all" && outcome !== outcomeFilter) {
        return false;
      }

      if (eventTypeFilter !== "all" && eventType !== eventTypeFilter) {
        return false;
      }

      if (!normalizedSearch) {
        return true;
      }

      const searchable = [
        eventType.toLowerCase(),
        outcome,
        ip.toLowerCase(),
        detailsToSearch(event?.details),
      ].join(" ");

      return searchable.includes(normalizedSearch);
    });
  }, [events, eventTypeFilter, outcomeFilter, searchQuery]);

  const summary = useMemo(() => {
    const denied = filteredEvents.filter((event) => {
      const outcome = String(event?.outcome || "").toLowerCase();
      return outcome === "denied" || outcome === "blocked";
    }).length;

    return {
      total: events.length,
      showing: filteredEvents.length,
      denied,
      ok: Math.max(0, filteredEvents.length - denied),
    };
  }, [events.length, filteredEvents]);

  return (
    <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-display text-lg text-emerald-300">Security Audit Feed</h2>
        <div className="flex flex-wrap gap-2 text-xs">
          <span className="rounded-full border border-slate-500/30 bg-slate-800/40 px-2 py-1 text-slate-300">
            showing {summary.showing}/{summary.total}
          </span>
          <span className="rounded-full border border-red-500/30 bg-red-950/30 px-2 py-1 text-red-200">
            denied {summary.denied}
          </span>
          <span className="rounded-full border border-emerald-500/30 bg-emerald-950/20 px-2 py-1 text-emerald-200">
            ok {summary.ok}
          </span>
        </div>
      </div>

      <div className="mb-4 grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <label className="text-xs uppercase tracking-wider text-slate-400">
          Outcome
          <select
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-2 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            value={outcomeFilter}
            onChange={(event) => setOutcomeFilter(event.target.value)}
          >
            <option value="all">all</option>
            <option value="ok">ok</option>
            <option value="allowed">allowed</option>
            <option value="denied">denied</option>
            <option value="blocked">blocked</option>
          </select>
        </label>

        <label className="text-xs uppercase tracking-wider text-slate-400">
          Event Type
          <select
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-2 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            value={eventTypeFilter}
            onChange={(event) => setEventTypeFilter(event.target.value)}
          >
            <option value="all">all</option>
            {eventTypeOptions.map((eventType) => (
              <option key={eventType} value={eventType}>
                {eventType}
              </option>
            ))}
          </select>
        </label>

        <label className="text-xs uppercase tracking-wider text-slate-400 xl:col-span-2">
          Search (event, ip, details)
          <input
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-2 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            value={searchQuery}
            onChange={(event) => setSearchQuery(event.target.value)}
            placeholder="rate_limit, admin_key_rotate, 127.0.0.1"
          />
        </label>
      </div>

      <div className="mb-4 flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => {
            setOutcomeFilter("all");
            setEventTypeFilter("all");
            setSearchQuery("");
          }}
          className="rounded-md border border-slate-500/40 bg-slate-800/50 px-3 py-2 text-xs font-semibold text-slate-200 transition hover:bg-slate-700/60"
        >
          Reset Filters
        </button>
        <button
          type="button"
          onClick={() => downloadCsv(filteredEvents)}
          disabled={filteredEvents.length === 0}
          className="rounded-md border border-emerald-500/40 bg-emerald-900/30 px-3 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-900/50 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Export CSV
        </button>
      </div>

      {error ? (
        <div className="mb-4 rounded-md border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">
          {error}
        </div>
      ) : null}

      <div className="overflow-x-auto">
        <table className="min-w-full text-left text-sm">
          <thead className="border-b border-slate-700 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-3 py-2">Timestamp</th>
              <th className="px-3 py-2">Event</th>
              <th className="px-3 py-2">Outcome</th>
              <th className="px-3 py-2">IP</th>
              <th className="px-3 py-2">Details</th>
            </tr>
          </thead>
          <tbody>
            {!externalData ? (
              <tr>
                <td className="px-3 py-4 text-slate-400" colSpan="5">
                  Loading audit events...
                </td>
              </tr>
            ) : filteredEvents.length === 0 ? (
              <tr>
                <td className="px-3 py-4 text-slate-400" colSpan="5">
                  No audit events match current filters.
                </td>
              </tr>
            ) : (
              filteredEvents.map((event, index) => (
                <tr
                  key={`${event?.ts || "ts"}-${event?.event_type || "event"}-${index}`}
                  className="border-b border-slate-800/80 hover:bg-slate-800/50"
                >
                  <td className="px-3 py-3 text-slate-200">{formatTimestamp(event?.ts)}</td>
                  <td className="px-3 py-3 text-slate-300">{formatToken(event?.event_type, "unknown")}</td>
                  <td className="px-3 py-3">
                    <span
                      className={`rounded-full border px-2 py-1 text-xs font-semibold uppercase ${outcomeClass(event?.outcome)}`}
                    >
                      {formatToken(event?.outcome, "unknown")}
                    </span>
                  </td>
                  <td className="px-3 py-3 font-mono text-slate-300">{event?.ip || "-"}</td>
                  <td className="px-3 py-3 font-mono text-xs text-slate-400">{summarizeDetails(event?.details)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
