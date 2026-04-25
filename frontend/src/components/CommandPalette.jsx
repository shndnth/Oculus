import { useCallback, useEffect, useMemo, useRef, useState } from "react";

const COMMANDS = [
  { id: "tab:overview", label: "Go to Overview", section: "Navigation", icon: "◉" },
  { id: "tab:threats", label: "Go to Threats", section: "Navigation", icon: "⚡" },
  { id: "tab:policies", label: "Go to Policies", section: "Navigation", icon: "🛡" },
  { id: "tab:keys", label: "Go to Keys", section: "Navigation", icon: "🔑" },
  { id: "tab:audit", label: "Go to Audit", section: "Navigation", icon: "📜" },
  { id: "tab:posture", label: "Go to Posture", section: "Navigation", icon: "✓" },
  { id: "action:export-csv", label: "Export Request Logs (CSV)", section: "Actions", icon: "↓" },
  { id: "action:refresh", label: "Force Refresh Data", section: "Actions", icon: "⟳" },
];

export default function CommandPalette({ open, onClose, onExecute }) {
  const [query, setQuery] = useState("");
  const inputRef = useRef(null);
  const [selectedIndex, setSelectedIndex] = useState(0);

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelectedIndex(0);
      // Focus after paint
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return COMMANDS;
    return COMMANDS.filter(
      (cmd) =>
        cmd.label.toLowerCase().includes(q) ||
        cmd.section.toLowerCase().includes(q) ||
        cmd.id.toLowerCase().includes(q)
    );
  }, [query]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [filtered.length]);

  const executeSelected = useCallback(() => {
    const cmd = filtered[selectedIndex];
    if (!cmd) return;
    onExecute(cmd.id);
    onClose();
  }, [filtered, selectedIndex, onExecute, onClose]);

  const handleKeyDown = useCallback(
    (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((i) => Math.min(i + 1, filtered.length - 1));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((i) => Math.max(i - 1, 0));
      } else if (e.key === "Enter") {
        e.preventDefault();
        executeSelected();
      }
    },
    [onClose, filtered.length, executeSelected]
  );

  if (!open) return null;

  // Group by section
  const sections = {};
  filtered.forEach((cmd, idx) => {
    if (!sections[cmd.section]) sections[cmd.section] = [];
    sections[cmd.section].push({ ...cmd, globalIdx: idx });
  });

  return (
    <div
      className="palette-overlay fixed inset-0 z-[9990] flex items-start justify-center bg-slate-950/70 pt-[15vh] backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      onKeyDown={handleKeyDown}
    >
      <div className="palette-box w-full max-w-lg overflow-hidden rounded-xl border border-slate-600/60 bg-slate-900/95 shadow-2xl ring-1 ring-emerald-500/20">
        {/* Search input */}
        <div className="flex items-center gap-3 border-b border-slate-700/60 px-4 py-3">
          <svg className="h-5 w-5 flex-shrink-0 text-slate-400" viewBox="0 0 20 20" fill="currentColor">
            <path fillRule="evenodd" d="M9 3.5a5.5 5.5 0 100 11 5.5 5.5 0 000-11zM2 9a7 7 0 1112.452 4.391l3.328 3.329a.75.75 0 11-1.06 1.06l-3.329-3.328A7 7 0 012 9z" clipRule="evenodd" />
          </svg>
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type a command…"
            className="w-full bg-transparent text-sm text-emerald-100 outline-none placeholder:text-slate-500"
          />
          <kbd className="flex-shrink-0 rounded border border-slate-600/50 bg-slate-800/60 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
            ESC
          </kbd>
        </div>

        {/* Results */}
        <div className="max-h-72 overflow-y-auto py-2">
          {filtered.length === 0 ? (
            <p className="px-4 py-6 text-center text-sm text-slate-500">
              No commands match "{query}"
            </p>
          ) : (
            Object.entries(sections).map(([section, cmds]) => (
              <div key={section}>
                <p className="px-4 pb-1 pt-2 text-[10px] uppercase tracking-widest text-slate-500">
                  {section}
                </p>
                {cmds.map((cmd) => (
                  <button
                    key={cmd.id}
                    onClick={() => {
                      onExecute(cmd.id);
                      onClose();
                    }}
                    onMouseEnter={() => setSelectedIndex(cmd.globalIdx)}
                    className={`flex w-full items-center gap-3 px-4 py-2 text-left text-sm transition ${
                      cmd.globalIdx === selectedIndex
                        ? "bg-emerald-900/30 text-emerald-200"
                        : "text-slate-300 hover:bg-slate-800/60"
                    }`}
                  >
                    <span className="flex h-6 w-6 flex-shrink-0 items-center justify-center rounded bg-slate-800/60 text-xs">
                      {cmd.icon}
                    </span>
                    <span>{cmd.label}</span>
                  </button>
                ))}
              </div>
            ))
          )}
        </div>

        {/* Footer hint */}
        <div className="flex items-center gap-3 border-t border-slate-700/60 px-4 py-2 text-[10px] text-slate-500">
          <span>↑↓ navigate</span>
          <span>↵ select</span>
          <span>esc close</span>
        </div>
      </div>
    </div>
  );
}
