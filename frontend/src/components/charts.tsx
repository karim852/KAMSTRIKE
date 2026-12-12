import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Named } from "@/lib/api";
import { nf } from "@/lib/format";

/*
 * Chart conventions (see the dataviz notes in the PR): one hue per chart unless colour
 * encodes severity; 2px lines; bars <= 22px thick with rounded data ends; hairline grid;
 * values labelled at the bar tip; text in text tokens, never the series colour.
 */
const AXIS = { stroke: "var(--faint)", fontSize: 11, tickLine: false, axisLine: false } as const;

function TipBox({ title, rows }: { title: string; rows: [string, string][] }) {
  return (
    <div className="rounded-md border bg-panel-3 px-3 py-2 text-xs shadow-xl">
      <div className="mb-1 font-medium text-foreground">{title}</div>
      {rows.map(([k, v]) => (
        <div key={k} className="flex justify-between gap-6 text-muted-foreground"><span>{k}</span><span className="font-mono text-foreground">{v}</span></div>
      ))}
    </div>
  );
}

/** Ranked horizontal bars. `colors` maps a row name to a fill; otherwise the accent. */
export function RankedBars({ data, unit, colors, height }: {
  data: Named[]; unit: string; colors?: Record<string, string>; height?: number;
}) {
  const h = height ?? Math.max(120, data.length * 34 + 8);
  return (
    <ResponsiveContainer width="100%" height={h}>
      <BarChart data={data} layout="vertical" margin={{ top: 0, right: 40, bottom: 0, left: 0 }} barCategoryGap={8}>
        <XAxis type="number" hide domain={[0, "dataMax"]} />
        <YAxis type="category" dataKey="name" width={128} {...AXIS} tick={{ fill: "var(--fg-dim)", fontSize: 12 }} />
        <Tooltip cursor={{ fill: "var(--panel-2)" }}
          content={({ active, payload }) => active && payload?.length
            ? <TipBox title={String(payload[0].payload.name)} rows={[[unit, nf.format(Number(payload[0].value))]]} /> : null} />
        <Bar dataKey="count" maxBarSize={20} radius={[0, 4, 4, 0]} isAnimationActive>
          {data.map((d) => <Cell key={d.name} fill={colors?.[d.name] ?? "var(--accent-brand)"} />)}
          <LabelList dataKey="count" position="right" fill="var(--fg-dim)" fontSize={12} formatter={(v: unknown) => nf.format(Number(v))} />
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}

/** Findings per scan over time, one series. */
export function HistoryArea({ data }: { data: { label: string; findings: number; critical: number; hosts: number }[] }) {
  return (
    <ResponsiveContainer width="100%" height={220}>
      <AreaChart data={data} margin={{ top: 10, right: 12, bottom: 0, left: -18 }}>
        <defs>
          <linearGradient id="hist-fill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="var(--accent-brand)" stopOpacity={0.22} />
            <stop offset="100%" stopColor="var(--accent-brand)" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid vertical={false} stroke="var(--line-soft)" />
        <XAxis dataKey="label" {...AXIS} minTickGap={24} />
        <YAxis allowDecimals={false} {...AXIS} />
        <Tooltip cursor={{ stroke: "var(--faint)", strokeWidth: 1 }}
          content={({ active, payload }) => {
            if (!active || !payload?.length) return null;
            const p = payload[0].payload;
            return <TipBox title={p.label} rows={[["findings", nf.format(p.findings)], ["critical", nf.format(p.critical)], ["hosts", nf.format(p.hosts)]]} />;
          }} />
        <Area type="monotone" dataKey="findings" stroke="var(--accent-brand)" strokeWidth={2} fill="url(#hist-fill)"
          dot={{ r: 3.5, fill: "var(--accent-brand)", stroke: "var(--panel)", strokeWidth: 2 }}
          activeDot={{ r: 5, fill: "var(--accent-brand)", stroke: "var(--panel)", strokeWidth: 2 }} />
      </AreaChart>
    </ResponsiveContainer>
  );
}

/** A single ratio as a ring. The number sits in the middle, so it never relies on colour. */
export function Ring({ value, label, sub }: { value: number | null; label: string; sub?: string }) {
  const r = 42, c = 2 * Math.PI * r, v = value ?? 0;
  return (
    <div className="flex items-center gap-4">
      <svg viewBox="0 0 100 100" className="size-[104px] shrink-0 -rotate-90" role="img" aria-label={`${label}: ${value == null ? "no data" : Math.round(v * 100) + "%"}`}>
        <circle cx="50" cy="50" r={r} fill="none" stroke="var(--panel-3)" strokeWidth="8" />
        <circle cx="50" cy="50" r={r} fill="none" stroke="var(--accent-brand)" strokeWidth="8" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - v)} className="transition-[stroke-dashoffset] duration-1000 ease-out"
          style={{ filter: "drop-shadow(0 0 6px color-mix(in oklab, var(--accent-brand) 45%, transparent))" }} />
        <text x="50" y="50" textAnchor="middle" dominantBaseline="central" transform="rotate(90 50 50)"
          className="fill-foreground font-semibold" fontSize="20">{value == null ? "—" : `${Math.round(v * 100)}%`}</text>
      </svg>
      <div>
        <div className="font-medium">{label}</div>
        {sub && <div className="mt-0.5 text-[13px] leading-snug text-muted-foreground">{sub}</div>}
      </div>
    </div>
  );
}
