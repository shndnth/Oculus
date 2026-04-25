import { useCallback, useMemo, useRef, useState } from "react";
import {
  ComposableMap,
  Geographies,
  Geography,
  Marker,
} from "react-simple-maps";

// Real world GeoJSON from jsDelivr CDN (Natural Earth 110m - loads in browser at runtime)
const GEO_URL = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

// --- 26 Real-world cities / regions with accurate coordinates -------------
const REGIONS = [
  { label: "New York", lat: 40.71, lng: -74.0 },
  { label: "Los Angeles", lat: 34.05, lng: -118.2 },
  { label: "Chicago", lat: 41.88, lng: -87.63 },
  { label: "São Paulo", lat: -23.55, lng: -46.63 },
  { label: "Buenos Aires", lat: -34.61, lng: -58.38 },
  { label: "London", lat: 51.51, lng: -0.13 },
  { label: "Paris", lat: 48.86, lng: 2.35 },
  { label: "Frankfurt", lat: 50.11, lng: 8.68 },
  { label: "Amsterdam", lat: 52.37, lng: 4.90 },
  { label: "Moscow", lat: 55.75, lng: 37.62 },
  { label: "Istanbul", lat: 41.01, lng: 28.95 },
  { label: "Lagos", lat: 6.52, lng: 3.38 },
  { label: "Johannesburg", lat: -26.20, lng: 28.04 },
  { label: "Cairo", lat: 30.04, lng: 31.24 },
  { label: "Dubai", lat: 25.20, lng: 55.27 },
  { label: "Mumbai", lat: 19.08, lng: 72.88 },
  { label: "Delhi", lat: 28.70, lng: 77.10 },
  { label: "Beijing", lat: 39.91, lng: 116.39 },
  { label: "Shanghai", lat: 31.23, lng: 121.47 },
  { label: "Seoul", lat: 37.57, lng: 126.98 },
  { label: "Tokyo", lat: 35.69, lng: 139.69 },
  { label: "Singapore", lat: 1.35, lng: 103.82 },
  { label: "Jakarta", lat: -6.21, lng: 106.85 },
  { label: "Sydney", lat: -33.87, lng: 151.21 },
  { label: "Toronto", lat: 43.65, lng: -79.38 },
  { label: "Tehran", lat: 35.69, lng: 51.39 },
];

// --- Hash IP to region index -----------------------------------------------
function hashIPToIndex(ip) {
  let h = 0;
  for (let i = 0; i < ip.length; i++) h = ((h << 5) - h + ip.charCodeAt(i)) | 0;
  return Math.abs(h) % REGIONS.length;
}

// --- Threat colour from block ratio ---------------------------------------
function threatColor(ratio) {
  if (ratio > 0.6) return "#ef4444";
  if (ratio > 0.3) return "#f59e0b";
  return "#34d399";
}
function threatLabel(ratio) {
  if (ratio > 0.6) return "Critical";
  if (ratio > 0.3) return "Elevated";
  return "Low";
}

// --- SVG arc between two [lng, lat] points projected by ComposableMap ------
// We pass projected pixel coords directly.
function ArcLine({ x1, y1, x2, y2, color, idx }) {
  const mx = (x1 + x2) / 2;
  const my = Math.min(y1, y2) - Math.abs(x2 - x1) * 0.22 - 12;
  const d = `M ${x1} ${y1} Q ${mx} ${my} ${x2} ${y2}`;
  return (
    <g>
      <defs>
        <linearGradient id={`arc-grad-${idx}`} gradientUnits="userSpaceOnUse" x1={x1} y1={y1} x2={x2} y2={y2}>
          <stop offset="0%" stopColor={color} stopOpacity="0" />
          <stop offset="50%" stopColor={color} stopOpacity="0.7" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path
        d={d}
        fill="none"
        stroke={`url(#arc-grad-${idx})`}
        strokeWidth="0.9"
        strokeDasharray="7 16"
        opacity="0.55"
      >
        <animate attributeName="stroke-dashoffset" from="0" to="-23"
          dur="1.6s" begin={`${idx * 0.35}s`} repeatCount="indefinite" />
      </path>
    </g>
  );
}

export default function ThreatMap({ recentLogs = [] }) {
  const [tooltip, setTooltip] = useState(null);
  const [mousePos, setMousePos] = useState({ x: 0, y: 0 });
  const [filterMode, setFilterMode] = useState("all");
  const wrapRef = useRef(null);

  const filteredLogs = useMemo(() => {
    if (filterMode === "bots") return recentLogs.filter((l) => l.is_bot);
    if (filterMode === "blocked") return recentLogs.filter((l) =>
      ["block"].includes(String(l.action || "").toLowerCase()) ||
      ["block"].includes(String(l.policy_decision || "").toLowerCase())
    );
    if (filterMode === "high") return recentLogs.filter((l) => (l.score ?? 1) < 0.3);
    return recentLogs;
  }, [recentLogs, filterMode]);

  const hotspots = useMemo(() => {
    const counts = new Array(REGIONS.length).fill(0);
    const blocked = new Array(REGIONS.length).fill(0);
    const scores = new Array(REGIONS.length).fill(0);
    const ips = Array.from({ length: REGIONS.length }, () => []);

    for (const log of filteredLogs) {
      const idx = hashIPToIndex(String(log.ip || ""));
      counts[idx]++;
      const isBlocked =
        log.is_bot ||
        ["block"].includes(String(log.action || "").toLowerCase()) ||
        ["block"].includes(String(log.policy_decision || "").toLowerCase());
      if (isBlocked) blocked[idx]++;
      scores[idx] += Number(log.score ?? 0.5);
      if (ips[idx].length < 4) ips[idx].push(log.ip);
    }

    return REGIONS.map((region, i) => {
      const ratio = counts[i] > 0 ? blocked[i] / counts[i] : 0;
      return {
        ...region,
        count: counts[i],
        blocked: blocked[i],
        ratio,
        avgScore: counts[i] > 0 ? scores[i] / counts[i] : 1,
        ips: ips[i],
        color: threatColor(ratio),
        riskLabel: threatLabel(ratio),
      };
    }).filter((h) => h.count > 0);
  }, [filteredLogs]);

  const maxCount = Math.max(1, ...hotspots.map((h) => h.count));

  // Top threat spots for arc beams
  const topSpots = useMemo(
    () => [...hotspots].sort((a, b) => b.blocked - a.blocked).slice(0, 6),
    [hotspots]
  );

  // Summary
  const totalRequests = filteredLogs.length;
  const totalBlocked = filteredLogs.filter(
    (l) => l.is_bot || ["block"].includes(String(l.action || "").toLowerCase())
  ).length;
  const botCount = filteredLogs.filter((l) => l.is_bot).length;
  const topThreat = [...hotspots].sort((a, b) => b.blocked - a.blocked)[0];

  const handleMouseMove = useCallback((e) => {
    const rect = wrapRef.current?.getBoundingClientRect();
    if (rect) setMousePos({ x: e.clientX - rect.left, y: e.clientY - rect.top });
  }, []);

  // Projected positions cache (populated via Marker onProjectionChange)
  const projCache = useRef({});

  // We store projected positions keyed by label when Markers render
  const [projPositions, setProjPositions] = useState({});
  const projRef = useRef({});

  const registerPos = useCallback((label, x, y) => {
    projRef.current[label] = { x, y };
  }, []);

  // Update state after markers render for arc drawing
  // We use a simple timeout debounce
  const arcTimer = useRef(null);
  const triggerArcUpdate = useCallback(() => {
    clearTimeout(arcTimer.current);
    arcTimer.current = setTimeout(() => {
      setProjPositions({ ...projRef.current });
    }, 80);
  }, []);

  return (
    <div
      className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl ring-1 ring-slate-700/70 overflow-hidden"
    >
      {/* -- Header ------------------------------------------------------- */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 pt-4 pb-3 border-b border-slate-800">
        <div className="flex items-center gap-3">
          <h2 className="font-display text-lg text-emerald-300">Threat Map</h2>
          <span className="rounded-full bg-emerald-950/60 border border-emerald-500/20 px-2 py-0.5 text-xs text-emerald-400 font-mono">
            {totalRequests} events
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {/* Filter pills */}
          {[
            { id: "all", label: "All" },
            { id: "bots", label: "Bots only" },
            { id: "blocked", label: "Blocked" },
            { id: "high", label: "High risk" },
          ].map((f) => (
            <button
              key={f.id}
              onClick={() => setFilterMode(f.id)}
              className={`rounded-full border px-3 py-1 text-xs font-medium transition-all ${filterMode === f.id
                  ? "border-emerald-500/60 bg-emerald-900/30 text-emerald-300"
                  : "border-slate-700 bg-slate-800/40 text-slate-400 hover:text-slate-200"
                }`}
            >{f.label}</button>
          ))}
        </div>
      </div>

      <div className="flex flex-col xl:flex-row">
        {/* -- Map -------------------------------------------------------- */}
        <div
          ref={wrapRef}
          className="relative flex-1 select-none"
          onMouseMove={handleMouseMove}
          onMouseLeave={() => setTooltip(null)}
          onDragStart={(e) => e.preventDefault()}
          style={{ background: "linear-gradient(180deg,#020c1b 0%,#020917 70%,#040a12 100%)", userSelect: "none" }}
        >
          <ComposableMap
            projection="geoNaturalEarth1"
            projectionConfig={{ scale: 153, center: [0, 0] }}
            width={800}
            height={400}
            style={{ width: "100%", height: "auto", display: "block" }}
          >
            {/* transparent full-bleed ocean rect so the div bg shows through */}

            {/* ZoomableGroup removed to lock map */}
              {/* World land masses */}
              <Geographies geography={GEO_URL}>
                {({ geographies }) =>
                  geographies.map((geo) => (
                    <Geography
                      key={geo.rsmKey}
                      geography={geo}
                      fill="#0f2235"
                      stroke="#1c3d5a"
                      strokeWidth={0.4}
                      style={{
                        default: { outline: "none" },
                        hover: { fill: "#132b45", outline: "none" },
                        pressed: { outline: "none" },
                      }}
                    />
                  ))
                }
              </Geographies>

              {/* Attack arc beams - draw before markers so they're behind dots */}
              {topSpots.length >= 2 &&
                topSpots.slice(1).map((spot, i) => {
                  const from = projPositions[spot.label];
                  const to = projPositions[topSpots[0].label];
                  if (!from || !to) return null;
                  return (
                    <ArcLine
                      key={`arc-${i}`}
                      x1={from.x} y1={from.y}
                      x2={to.x} y2={to.y}
                      color={spot.color}
                      idx={i}
                    />
                  );
                })
              }

              {/* Hotspot markers */}
              {hotspots.map((spot, i) => {
                const r = (3 + (spot.count / maxCount) * 11);
                return (
                  <Marker
                    key={spot.label}
                    coordinates={[spot.lng, spot.lat]}
                    onMouseEnter={() => setTooltip(spot)}
                    onMouseLeave={() => setTooltip(null)}
                    style={{ cursor: "pointer" }}
                  >
                    {/* Register projected position for arc drawing */}
                    {(() => {
                      // This is a trick: Marker passes its x/y through transform
                      // We'll use a ref+callback pattern via a transparent element
                      return (
                        <g
                          ref={(el) => {
                            if (!el) return;
                            const t = el.parentElement?.getAttribute?.("transform") || "";
                            const m = t.match(/translate\(([^,]+),([^)]+)\)/);
                            if (m) {
                              const px = parseFloat(m[1]);
                              const py = parseFloat(m[2]);
                              if (
                                projRef.current[spot.label]?.x !== px ||
                                projRef.current[spot.label]?.y !== py
                              ) {
                                registerPos(spot.label, px, py);
                                triggerArcUpdate();
                              }
                            }
                          }}
                        >
                          {/* Outer glow */}
                          <circle r={r * 2.5} fill={spot.color} opacity={0.07} />

                          {/* Pulse rings - using CSS animation */}
                          <circle r={r} fill="none" stroke={spot.color} strokeWidth={0.7}
                            opacity="0.5" className="map-pulse"
                            style={{ animationDelay: `${i * 0.25}s` }} />
                          <circle r={r * 0.75} fill="none" stroke={spot.color} strokeWidth={0.5}
                            opacity="0.3" className="map-pulse"
                            style={{ animationDelay: `${i * 0.25 + 0.6}s` }} />

                          {/* Solid core */}
                          <circle r={r * 0.5} fill={spot.color} opacity={0.92} />

                          {/* Count badge */}
                          {spot.count > 0 && (
                            <text
                              y={-r - 2}
                              textAnchor="middle"
                              fontSize={5.5}
                              fill="#94a3b8"
                              fontFamily="JetBrains Mono, monospace"
                            >
                              {spot.count}
                            </text>
                          )}
                        </g>
                      );
                    })()}
                  </Marker>
                );
              })}
            {/* ZoomableGroup closed */}
          </ComposableMap>

          {/* Legend */}
          <div className="absolute bottom-2 left-3 flex gap-3 text-[10px] text-slate-400 pointer-events-none">
            <span className="flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-emerald-400 inline-block" />Low
            </span>
            <span className="flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-amber-400 inline-block" />Elevated
            </span>
            <span className="flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-red-400 inline-block" />Critical
            </span>
          </div>
        
          {/* Floating tooltip */}
          {tooltip && (
            <div
              className="pointer-events-none absolute z-20 rounded-lg border border-slate-600/60 bg-slate-950/96 p-3 shadow-2xl backdrop-blur-sm text-xs"
              style={{
                left: Math.min(mousePos.x + 14, (wrapRef.current?.clientWidth ?? 600) - 180),
                top: Math.max(mousePos.y - 90, 8),
                minWidth: "170px",
              }}
            >
              <div className="mb-2 flex items-center justify-between gap-4">
                <span className="font-semibold text-slate-100 text-sm">{tooltip.label}</span>
                <span
                  className="rounded-full border px-1.5 py-0.5 text-[10px] font-bold uppercase"
                  style={{ borderColor: tooltip.color + "50", color: tooltip.color, background: tooltip.color + "15" }}
                >
                  {tooltip.riskLabel}
                </span>
              </div>
              <div className="space-y-1.5 text-slate-400">
                <div className="flex justify-between gap-6">
                  <span>Requests</span>
                  <span className="text-slate-200 font-mono">{tooltip.count}</span>
                </div>
                <div className="flex justify-between gap-6">
                  <span>Blocked</span>
                  <span className="font-mono font-semibold" style={{ color: tooltip.color }}>{tooltip.blocked}</span>
                </div>
                <div className="flex justify-between gap-6">
                  <span>Block rate</span>
                  <span className="text-slate-200 font-mono">
                    {tooltip.count > 0 ? (tooltip.ratio * 100).toFixed(0) : 0}%
                  </span>
                </div>
                {tooltip.ips.length > 0 && (
                  <div className="mt-2 pt-2 border-t border-slate-800">
                    <div className="mb-1 text-slate-500 text-[10px] uppercase tracking-wider">Sample IPs</div>
                    {tooltip.ips.map((ip) => (
                      <div key={ip} className="font-mono text-emerald-400 text-[10px]">{ip}</div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* -- Sidebar ----------------------------------------------------- */}
        <div className="xl:w-56 border-t xl:border-t-0 xl:border-l border-slate-800 p-4 flex flex-col gap-3 min-w-0">
          <div className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold">Live Stats</div>

          <div className="rounded-lg border border-slate-700/50 bg-slate-950/50 p-3">
            <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">Total Events</div>
            <div className="text-2xl font-bold text-emerald-300 font-mono">{totalRequests.toLocaleString()}</div>
          </div>

          <div className="rounded-lg border border-red-900/40 bg-red-950/20 p-3">
            <div className="text-[10px] uppercase tracking-wider text-red-400/70 mb-1">Blocked</div>
            <div className="text-2xl font-bold text-red-400 font-mono">{totalBlocked.toLocaleString()}</div>
            {totalRequests > 0 && (
              <div className="text-[10px] text-slate-500 mt-0.5">
                {((totalBlocked / totalRequests) * 100).toFixed(1)}% block rate
              </div>
            )}
          </div>

          <div className="rounded-lg border border-amber-900/40 bg-amber-950/20 p-3">
            <div className="text-[10px] uppercase tracking-wider text-amber-400/70 mb-1">Bot Detections</div>
            <div className="text-2xl font-bold text-amber-400 font-mono">{botCount.toLocaleString()}</div>
          </div>

          {topThreat && (
            <div className="rounded-lg border border-slate-700/50 bg-slate-950/50 p-3">
              <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">Top Threat</div>
              <div className="text-sm font-semibold" style={{ color: topThreat.color }}>
                {topThreat.label}
              </div>
              <div className="text-xs text-slate-400 font-mono mt-0.5">
                {topThreat.blocked} blocked · {(topThreat.ratio * 100).toFixed(0)}%
              </div>
            </div>
          )}

          {hotspots.length > 0 && (
            <div>
              <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-2">Active Regions</div>
              <div className="space-y-1 max-h-44 overflow-y-auto pr-1">
                {[...hotspots]
                  .sort((a, b) => b.count - a.count)
                  .map((spot) => (
                    <div
                      key={spot.label}
                      className="flex items-center justify-between text-[11px] rounded px-1.5 py-1 hover:bg-slate-800/50 transition-colors cursor-default"
                      onMouseEnter={() => setTooltip(spot)}
                      onMouseLeave={() => setTooltip(null)}
                    >
                      <span className="flex items-center gap-1.5 min-w-0">
                        <span
                          className="inline-block h-1.5 w-1.5 rounded-full flex-shrink-0"
                          style={{ background: spot.color }}
                        />
                        <span className="text-slate-300 truncate">{spot.label}</span>
                      </span>
                      <span className="font-mono text-slate-400 ml-2 flex-shrink-0">{spot.count}</span>
                    </div>
                  ))
                }
              </div>
            </div>
          )}

          {hotspots.length === 0 && (
            <div className="text-center text-slate-600 text-xs mt-4">
              No active threats
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
