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

function formatDuration(seconds) {
  const safe = Math.max(0, Number(seconds) || 0);
  if (safe < 60) return `${Math.floor(safe)}s`;

  const minutes = Math.floor(safe / 60);
  if (minutes < 60) return `${minutes}m`;

  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ${minutes % 60}m`;

  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}

function statusClass(value) {
  switch ((value || "").toLowerCase()) {
    case "active":
      return "text-emerald-300 bg-emerald-900/20 border-emerald-500/40";
    case "retired":
      return "text-slate-300 bg-slate-800/40 border-slate-500/30";
    case "disabled":
      return "text-red-300 bg-red-950/30 border-red-500/30";
    default:
      return "text-amber-300 bg-amber-900/30 border-amber-500/30";
  }
}

function rotationClass(row) {
  const expires = Number(row?.expires_in_seconds ?? 0);
  const expired = typeof row?.expires_in_seconds === "number" && expires <= 0;

  if (expired) return "text-red-300 bg-red-950/40 border-red-500/30";
  if (row?.rotation_due) return "text-amber-200 bg-amber-900/30 border-amber-500/30";
  return "text-emerald-200 bg-emerald-900/20 border-emerald-500/30";
}

function expiryLabel(row) {
  if (typeof row?.expires_in_seconds !== "number") {
    return "No expiry";
  }

  const expiresIn = Number(row.expires_in_seconds);
  if (expiresIn <= 0) {
    return `Expired ${formatDuration(Math.abs(expiresIn))} ago`;
  }
  return `In ${formatDuration(expiresIn)}`;
}

function actionButtonClass(tone) {
  switch (tone) {
    case "red":
      return "border-red-500/40 bg-red-950/30 text-red-200 hover:bg-red-900/40";
    case "amber":
      return "border-amber-500/40 bg-amber-950/30 text-amber-200 hover:bg-amber-900/40";
    default:
      return "border-emerald-500/40 bg-emerald-950/30 text-emerald-200 hover:bg-emerald-900/40";
  }
}

export default function AdminKeysTable({
  now,
  keys,
  loading,
  error,
  manageEnabled,
  onRotate,
  onDisable,
  onRetire,
  isActionBusy,
}) {
  const rows = Array.isArray(keys) ? keys : [];

  return (
    <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-display text-lg text-emerald-300">Admin Key Rotation Inventory</h2>
        <p className="text-xs uppercase tracking-wider text-slate-400">Snapshot: {formatTimestamp(now)}</p>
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
              <th className="px-3 py-2">Key ID</th>
              <th className="px-3 py-2">Status</th>
              <th className="px-3 py-2">Scopes</th>
              <th className="px-3 py-2">Expires</th>
              <th className="px-3 py-2">Rotation</th>
              <th className="px-3 py-2">Fingerprint</th>
              <th className="px-3 py-2">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td className="px-3 py-4 text-slate-400" colSpan="7">
                  Loading key inventory...
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr>
                <td className="px-3 py-4 text-slate-400" colSpan="7">
                  No key metadata available.
                </td>
              </tr>
            ) : (
              rows.map((row) => {
                const scopes = Array.isArray(row?.scopes) && row.scopes.length > 0 ? row.scopes.join(", ") : "-";
                const expiresIn = Number(row?.expires_in_seconds ?? 0);
                const expired = typeof row?.expires_in_seconds === "number" && expiresIn <= 0;
                const rotationLabel = expired ? "Expired" : row?.rotation_due ? "Due" : "Healthy";

                const keyId = String(row?.key_id || "");
                const status = String(row?.status || "").toLowerCase();
                const rotateBusy = Boolean(isActionBusy?.("rotate", keyId));
                const disableBusy = Boolean(isActionBusy?.("disabled", keyId));
                const retireBusy = Boolean(isActionBusy?.("retired", keyId));

                const canRotate = manageEnabled && status === "active";
                const canDisable = manageEnabled && status === "active";
                const canRetire = manageEnabled && status !== "retired";

                return (
                  <tr key={`${row?.key_id || "key"}-${row?.key_fingerprint || "fp"}`} className="border-b border-slate-800/80 hover:bg-slate-800/50">
                    <td className="px-3 py-3 font-mono text-emerald-200">{row?.key_id || "-"}</td>
                    <td className="px-3 py-3">
                      <span className={`rounded-full border px-2 py-1 text-xs font-semibold uppercase ${statusClass(row?.status)}`}>
                        {formatToken(row?.status, "unknown")}
                      </span>
                    </td>
                    <td className="px-3 py-3 text-slate-300">{formatToken(scopes, "-")}</td>
                    <td className="px-3 py-3 text-slate-300">
                      {expiryLabel(row)}
                      <div className="text-xs text-slate-500">{formatTimestamp(row?.not_after)}</div>
                    </td>
                    <td className="px-3 py-3">
                      <span className={`rounded-full border px-2 py-1 text-xs font-semibold uppercase ${rotationClass(row)}`}>
                        {rotationLabel}
                      </span>
                    </td>
                    <td className="px-3 py-3 font-mono text-slate-300">{row?.key_fingerprint || "-"}</td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => onRotate?.(keyId)}
                          disabled={!canRotate || rotateBusy}
                          className={`rounded border px-2 py-1 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${actionButtonClass("emerald")}`}
                        >
                          {rotateBusy ? "Rotating..." : "Rotate"}
                        </button>
                        <button
                          type="button"
                          onClick={() => onDisable?.(keyId)}
                          disabled={!canDisable || disableBusy}
                          className={`rounded border px-2 py-1 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${actionButtonClass("amber")}`}
                        >
                          {disableBusy ? "Disabling..." : "Disable"}
                        </button>
                        <button
                          type="button"
                          onClick={() => onRetire?.(keyId)}
                          disabled={!canRetire || retireBusy}
                          className={`rounded border px-2 py-1 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${actionButtonClass("red")}`}
                        >
                          {retireBusy ? "Retiring..." : "Retire"}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
