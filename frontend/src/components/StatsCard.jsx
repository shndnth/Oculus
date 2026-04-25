import { useMemo } from "react";

const toneMap = {
  emerald: {
    border: "border-emerald-500/30",
    title: "text-emerald-300/80",
    value: "text-emerald-300",
    glow: "ring-1 ring-emerald-500/40",
    spark: "#34d399",
    trendUp: "text-emerald-400",
    trendDown: "text-red-400",
  },
  cyan: {
    border: "border-cyan-400/30",
    title: "text-cyan-300/80",
    value: "text-cyan-300",
    glow: "ring-1 ring-cyan-500/40",
    spark: "#22d3ee",
    trendUp: "text-cyan-400",
    trendDown: "text-red-400",
  },
  amber: {
    border: "border-amber-400/30",
    title: "text-amber-300/80",
    value: "text-amber-300",
    glow: "ring-1 ring-amber-500/40",
    spark: "#fbbf24",
    trendUp: "text-amber-400",
    trendDown: "text-emerald-400",
  },
  red: {
    border: "border-red-400/30",
    title: "text-red-300/80",
    value: "text-red-300",
    glow: "ring-1 ring-red-500/40",
    spark: "#f87171",
    trendUp: "text-red-400",
    trendDown: "text-emerald-400",
  },
};

function TrendArrow({ current, previous, palette, invertTrend }) {
  if (previous == null || current == null) return null;
  const cur = Number(current);
  const prev = Number(previous);
  if (!isFinite(cur) || !isFinite(prev) || prev === 0) return null;

  const pctChange = ((cur - prev) / Math.abs(prev)) * 100;
  if (Math.abs(pctChange) < 0.1) return null;

  const isUp = pctChange > 0;
  // For "red" tone (blocked, danger), UP is bad; for "emerald" tone, UP is good
  const colorClass = invertTrend
    ? isUp ? palette.trendDown : palette.trendUp
    : isUp ? palette.trendUp : palette.trendDown;

  return (
    <span className={`ml-1.5 inline-flex items-center gap-0.5 text-xs font-medium ${colorClass}`}>
      {isUp ? "▲" : "▼"}
      {Math.abs(pctChange).toFixed(1)}%
    </span>
  );
}

function Sparkline({ data, color }) {
  const points = useMemo(() => {
    if (!data || data.length < 2) return null;
    const nums = data.map(Number).filter(isFinite);
    if (nums.length < 2) return null;
    const min = Math.min(...nums);
    const max = Math.max(...nums);
    const range = max - min || 1;
    const w = 100;
    const h = 28;
    const step = w / (nums.length - 1);
    return nums
      .map((v, i) => {
        const x = i * step;
        const y = h - ((v - min) / range) * h;
        return `${x},${y}`;
      })
      .join(" ");
  }, [data]);

  if (!points) return null;

  return (
    <svg
      viewBox="0 0 100 28"
      className="mt-2 h-7 w-full opacity-70"
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <polyline
        points={points}
        fill="none"
        stroke={color}
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export default function StatsCard({
  title,
  value,
  subtitle,
  tone = "emerald",
  sparkData,
  prevValue,
  invertTrend = false,
}) {
  const palette = toneMap[tone] || toneMap.emerald;

  return (
    <article
      className={`animate-reveal rounded-xl border bg-slate-900/40 backdrop-blur-xl p-5 transition-all duration-300 hover:scale-[1.02] hover:bg-slate-900/50 hover:shadow-lg hover:shadow-[${palette.spark}]/10 ${palette.border} ${palette.glow}`}
    >
      <p className={`text-xs uppercase tracking-widest ${palette.title}`}>{title}</p>
      <div className="mt-2 flex items-baseline">
        <p className={`text-3xl font-semibold ${palette.value}`}>{value}</p>
        <TrendArrow current={value} previous={prevValue} palette={palette} invertTrend={invertTrend} />
      </div>
      {sparkData && sparkData.length > 1 ? (
        <Sparkline data={sparkData} color={palette.spark} />
      ) : (
        <p className="mt-1 text-sm text-slate-300">{subtitle}</p>
      )}
      {sparkData && sparkData.length > 1 && (
        <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>
      )}
    </article>
  );
}
