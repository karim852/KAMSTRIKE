import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { geoEqualEarth, geoGraticule10, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { Topology, GeometryCollection } from "topojson-specification";
import type { FeatureCollection } from "geojson";
import land110 from "world-atlas/land-110m.json";
import { Crosshair, Flame, Globe2, MapPin, Minus, Plus, Radio, RotateCcw } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import CountUp from "@/components/reactbits/CountUp";
import DecryptedText from "@/components/reactbits/DecryptedText";
import { EmptyState, PageHeader, SEV_VAR, SeverityBadge } from "@/components/kit";
import { SEV_RANK, SEVERITIES, useApi, type Severity } from "@/lib/api";
import { nf } from "@/lib/format";
import { navigate } from "@/lib/router";
import { useApp } from "@/lib/context";
import { cn } from "@/lib/utils";

interface Point {
  host: string; scan: string; lat: number; lon: number; location: string; country: string; org: string;
  vendor: string; model: string; device_type: string; max_severity: Severity; findings: number;
}

/* ------------------------------------------------------------------ geometry */
const W = 1000, H = 520, STEP = 7;
const topo = land110 as unknown as Topology<{ land: GeometryCollection }>;
const land = feature(topo, topo.objects.land) as unknown as FeatureCollection;
const projection = geoEqualEarth().fitExtent([[10, 10], [W - 10, H - 10]], { type: "Sphere" } as never);
const path = geoPath(projection);
const graticule = path(geoGraticule10()) || "";
const sphere = path({ type: "Sphere" } as never) || "";

/** Land drawn as a dot matrix: the land shape is rasterised once and sampled on a grid. */
let DOTS: [number, number][] | null = null;
function landDots(): [number, number][] {
  if (DOTS) return DOTS;
  const canvas = document.createElement("canvas");
  canvas.width = W; canvas.height = H;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return (DOTS = []);
  ctx.fillStyle = "#fff";
  ctx.fill(new Path2D(path(land) || ""));
  const px = ctx.getImageData(0, 0, W, H).data;
  const out: [number, number][] = [];
  for (let y = STEP / 2; y < H; y += STEP) {
    for (let x = STEP / 2; x < W; x += STEP) {
      if (px[(Math.floor(y) * W + Math.floor(x)) * 4 + 3] > 128) out.push([x, y]);
    }
  }
  return (DOTS = out);
}

/**
 * Where the devices from your own scans are. Positions come from KamStrike's optional
 * geolocation stage; the map geometry is bundled, so nothing is fetched to draw it.
 */
export default function WorldMap() {
  const { openNewScan } = useApp();
  const { data, loading } = useApi<Point[]>("/api/map", { pollMs: 30000 });
  const [hidden, setHidden] = useState<Set<Severity>>(new Set());
  const [hover, setHover] = useState<Point | null>(null);
  const [active, setActive] = useState<Point | null>(null);
  const [view, setView] = useState({ k: 1, x: 0, y: 0 });
  const drag = useRef<{ x: number; y: number; moved: boolean } | null>(null);
  // one path for ~2,400 dots keeps the DOM small; it fades in as a whole
  const dotsPath = useMemo(() => landDots().map(([x, y]) => `M${x - 1.6},${y}a1.6,1.6 0 1,0 3.2,0a1.6,1.6 0 1,0 -3.2,0`).join(""), []);

  const all = data || [];
  const points = useMemo(() => all
    .filter((p) => !hidden.has(p.max_severity))
    .map((p) => ({ ...p, xy: projection([p.lon, p.lat]) as [number, number] | null }))
    .filter((p): p is Point & { xy: [number, number] } => !!p.xy)
    .sort((a, b) => SEV_RANK[a.max_severity] - SEV_RANK[b.max_severity]), [all, hidden]);

  const counts = useMemo(() => Object.fromEntries(SEVERITIES.map((s) => [s, all.filter((p) => p.max_severity === s).length])) as Record<Severity, number>, [all]);
  const countries = useMemo(() => {
    const m = new Map<string, { n: number; worst: Severity }>();
    for (const p of all) {
      const key = p.country || "Unknown";
      const cur = m.get(key) || { n: 0, worst: "info" as Severity };
      cur.n += 1;
      if (SEV_RANK[p.max_severity] > SEV_RANK[cur.worst]) cur.worst = p.max_severity;
      m.set(key, cur);
    }
    return [...m.entries()].sort((a, b) => b[1].n - a[1].n);
  }, [all]);
  const maxCountry = Math.max(1, ...countries.map(([, c]) => c.n));

  const zoomTo = (k: number, cx = W / 2, cy = H / 2) =>
    setView(k <= 1 ? { k: 1, x: 0, y: 0 } : { k, x: (W / 2 - cx) * k, y: (H / 2 - cy) * k });
  const zoomBy = (f: number) => setView((v) => {
    const k = Math.min(8, Math.max(1, v.k * f));
    return k === 1 ? { k, x: 0, y: 0 } : { k, x: v.x * (k / v.k), y: v.y * (k / v.k) };
  });
  const focus = (p: Point & { xy: [number, number] }) => { setActive(p); zoomTo(Math.max(view.k, 3), p.xy[0], p.xy[1]); };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { setActive(null); zoomTo(1); } };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const tip = hover || active;
  const tipXY = tip ? points.find((p) => p.host === tip.host)?.xy : null;
  const screen = tipXY ? { x: ((tipXY[0] - W / 2) * view.k + W / 2 + view.x) / W, y: ((tipXY[1] - H / 2) * view.k + H / 2 + view.y) / H } : null;
  const total = all.length;

  return (
    <div>
      <PageHeader title="World map"
        description="Every geolocated device from your scans, coloured by its worst finding. Turn on the geolocation stage when you launch a scan to place hosts here." />

      {!loading && total === 0 ? (
        <EmptyState icon={<Globe2 />} title="No geolocated devices yet"
          action={<Button onClick={openNewScan}><Plus />New scan with geolocation</Button>}>
          Geolocation is off by default because it sends each IP to a lookup service. Tick
          "Geolocation lookup" when you launch a scan, or pass <code className="font-mono">--geoip</code> on the command line.
        </EmptyState>
      ) : (
        <div className="space-y-4">
          {/* ------------------------------------------------------------- HUD */}
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Hud icon={Crosshair} label="Devices placed" value={total} />
            <Hud icon={Globe2} label="Countries" value={countries.length} />
            <Hud icon={Flame} label="Critical devices" value={counts.critical} tone="text-critical" />
            <Hud icon={Radio} label="High devices" value={counts.high} tone="text-high" />
          </div>

          <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
            <Card className="relative gap-0 overflow-hidden border-brand-dim/30 py-0">
              {/* severity toggles */}
              <div className="absolute top-3 left-3 z-20 flex flex-wrap gap-1.5">
                {SEVERITIES.map((s) => {
                  const on = !hidden.has(s);
                  return (
                    <button key={s} type="button" aria-pressed={on}
                      onClick={() => setHidden((h) => { const n = new Set(h); if (on) n.add(s); else n.delete(s); return n; })}
                      className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11.5px] capitalize backdrop-blur transition",
                        on ? "border-line bg-black/60 text-fg-dim" : "border-transparent bg-black/30 text-faint line-through")}>
                      <span className="size-2 rounded-full" style={{ background: on ? SEV_VAR[s] : "var(--faint)", boxShadow: on ? `0 0 8px ${SEV_VAR[s]}` : undefined }} />
                      {s}<span className="font-mono text-faint">{counts[s]}</span>
                    </button>
                  );
                })}
              </div>
              <div className="absolute top-3 right-3 z-20 flex flex-col gap-1">
                <Button size="icon" variant="outline" className="bg-black/60 backdrop-blur" aria-label="Zoom in" onClick={() => zoomBy(1.6)}><Plus /></Button>
                <Button size="icon" variant="outline" className="bg-black/60 backdrop-blur" aria-label="Zoom out" onClick={() => zoomBy(1 / 1.6)}><Minus /></Button>
                <Button size="icon" variant="outline" className="bg-black/60 backdrop-blur" aria-label="Reset view" onClick={() => { setActive(null); zoomTo(1); }}><RotateCcw /></Button>
              </div>
              {/* corner brackets + coordinates readout, the "targeting" frame */}
              <Corners />
              <div className="pointer-events-none absolute bottom-3 left-4 z-20 font-mono text-[10.5px] tracking-wider text-brand/70">
                {tip ? <DecryptedText key={tip.host} text={`LAT ${tip.lat.toFixed(2)}  LON ${tip.lon.toFixed(2)}  ${tip.host}`} speed={14} /> : `ZOOM ${view.k.toFixed(1)}x  ·  ${points.length} TRACKED`}
              </div>

              <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto w-full touch-none select-none"
                role="img" aria-label={`World map with ${points.length} devices`}
                style={{ background: "radial-gradient(ellipse 70% 60% at 50% 45%, #04140f 0%, #000 75%)" }}
                onPointerDown={(e) => { drag.current = { x: e.clientX, y: e.clientY, moved: false }; }}
                onPointerMove={(e) => {
                  if (!drag.current || view.k <= 1) return;
                  const rect = (e.currentTarget as SVGSVGElement).getBoundingClientRect();
                  const s = W / rect.width;
                  const dx = (e.clientX - drag.current.x) * s, dy = (e.clientY - drag.current.y) * s;
                  if (Math.abs(dx) + Math.abs(dy) > 2) drag.current.moved = true;
                  drag.current.x = e.clientX; drag.current.y = e.clientY;
                  setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
                }}
                onPointerUp={() => { if (drag.current && !drag.current.moved && !hover) setActive(null); drag.current = null; }}
                onPointerLeave={() => { drag.current = null; }}
                onWheel={(e) => zoomBy(e.deltaY < 0 ? 1.2 : 1 / 1.2)}>
                <defs>
                  <radialGradient id="pin-glow">
                    <stop offset="0%" stopColor="#fff" stopOpacity="0.9" />
                    <stop offset="100%" stopColor="#fff" stopOpacity="0" />
                  </radialGradient>
                  <linearGradient id="sweep" x1="0" x2="1">
                    <stop offset="0%" stopColor="var(--accent-brand)" stopOpacity="0" />
                    <stop offset="80%" stopColor="var(--accent-brand)" stopOpacity="0.06" />
                    <stop offset="100%" stopColor="var(--accent-brand)" stopOpacity="0.28" />
                  </linearGradient>
                  <clipPath id="sphere-clip"><path d={sphere} /></clipPath>
                </defs>

                <g style={{
                  transform: `translate(${W / 2 + view.x}px, ${H / 2 + view.y}px) scale(${view.k}) translate(${-W / 2}px, ${-H / 2}px)`,
                  transformOrigin: "0 0", transformBox: "view-box",
                  transition: drag.current ? "none" : "transform 0.7s cubic-bezier(0.22, 1, 0.36, 1)",
                }}>
                  <path d={sphere} fill="none" stroke="var(--line)" strokeWidth={1 / view.k} />
                  <path d={graticule} fill="none" stroke="#0c1a17" strokeWidth={0.6 / view.k} />
                  {/* dot-matrix land, fading in from west to east */}
                  <path d={dotsPath} fill="#1f574a" className="map-land" />

                  {/* radar sweep, clipped to the globe */}
                  <g clipPath="url(#sphere-clip)" className="pointer-events-none">
                    <rect className="map-sweep" x={-260} y={0} width={260} height={H} fill="url(#sweep)" />
                  </g>

                  {/* pins */}
                  {points.map((p, i) => {
                    const color = SEV_VAR[p.max_severity];
                    const r = (3 + Math.min(4, Math.sqrt(p.findings))) / Math.sqrt(view.k);
                    const hot = SEV_RANK[p.max_severity] >= 3;
                    const isOn = active?.host === p.host || hover?.host === p.host;
                    return (
                      <g key={p.host} transform={`translate(${p.xy[0]} ${p.xy[1]})`}>
                      <motion.g
                        initial={{ opacity: 0, scale: 0 }} animate={{ opacity: 1, scale: 1 }}
                        transition={{ delay: 0.6 + i * 0.025, type: "spring", stiffness: 300, damping: 18 }}
                        className="cursor-pointer outline-none" tabIndex={0} role="button"
                        aria-label={`${p.host}, ${p.vendor || "unidentified"}, worst finding ${p.max_severity}`}
                        onPointerEnter={() => setHover(p)} onPointerLeave={() => setHover(null)}
                        onFocus={() => setHover(p)} onBlur={() => setHover(null)}
                        onClick={(e) => { e.stopPropagation(); focus(p); }}
                        onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); focus(p); } }}>
                        {hot && (
                          <>
                            <circle r={r} fill="none" strokeWidth={1.2 / view.k} className="map-ping" style={{ stroke: color, animationDelay: `${(i % 7) * 260}ms` }} />
                            <circle r={r} fill="none" strokeWidth={1 / view.k} className="map-ping" style={{ stroke: color, animationDelay: `${(i % 7) * 260 + 900}ms` }} />
                          </>
                        )}
                        <circle r={r * 3.2} style={{ fill: color }} opacity={isOn ? 0.28 : 0.12} />
                        <circle r={r} style={{ fill: color }} stroke="#000" strokeWidth={1.2 / view.k} />
                        <circle r={r * 0.45} fill="url(#pin-glow)" />
                        {isOn && (
                          <g className="pointer-events-none">
                            <circle r={r * 2.4} fill="none" stroke="#fff" strokeWidth={1 / view.k} strokeDasharray={`${3 / view.k} ${2 / view.k}`} className="map-spin" />
                            <line x1={-r * 4} x2={-r * 2.6} y1={0} y2={0} stroke="#fff" strokeWidth={1 / view.k} />
                            <line x1={r * 2.6} x2={r * 4} y1={0} y2={0} stroke="#fff" strokeWidth={1 / view.k} />
                            <line y1={-r * 4} y2={-r * 2.6} x1={0} x2={0} stroke="#fff" strokeWidth={1 / view.k} />
                            <line y1={r * 2.6} y2={r * 4} x1={0} x2={0} stroke="#fff" strokeWidth={1 / view.k} />
                          </g>
                        )}
                      </motion.g>
                      </g>
                    );
                  })}
                </g>
              </svg>

              {/* floating device card */}
              <AnimatePresence>
                {tip && screen && (
                  <motion.div key={tip.host}
                    initial={{ opacity: 0, y: 6, scale: 0.97 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: 4 }}
                    transition={{ duration: 0.18 }}
                    className="pointer-events-auto absolute z-30 w-[260px] rounded-lg border bg-black/85 p-3 text-sm shadow-2xl backdrop-blur"
                    style={{
                      left: `clamp(8px, calc(${screen.x * 100}% + 18px), calc(100% - 268px))`,
                      top: `clamp(8px, calc(${screen.y * 100}% - 40px), calc(100% - 170px))`,
                      boxShadow: `0 0 0 1px color-mix(in oklab, ${SEV_VAR[tip.max_severity]} 40%, transparent), 0 20px 40px -10px #000`,
                    }}>
                    <div className="flex items-center gap-2">
                      <MapPin className="size-3.5 text-brand" />
                      <span className="font-mono text-[12.5px] font-medium">{tip.host}</span>
                      <SeverityBadge severity={tip.max_severity} className="ml-auto min-w-0" />
                    </div>
                    <div className="mt-2 text-fg-dim">{[tip.vendor, tip.model].filter(Boolean).join(" ") || "Unidentified"}</div>
                    <div className="text-[12.5px] text-muted-foreground">{tip.location || tip.country}{tip.org ? ` · ${tip.org}` : ""}</div>
                    <div className="mt-2.5 flex items-center gap-2">
                      <Badge variant="secondary">{nf.format(tip.findings)} findings</Badge>
                      {active?.host === tip.host && (
                        <Button size="sm" variant="outline" className="ml-auto h-7" onClick={() => navigate("scans", tip.scan)}>Open scan</Button>
                      )}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </Card>

            {/* --------------------------------------------------------- sidebar */}
            <div className="space-y-4">
              <Card className="gap-3 py-4">
                <div className="px-4 text-[11px] font-semibold tracking-[0.09em] text-faint uppercase">By country</div>
                <ul className="max-h-[300px] space-y-2.5 overflow-y-auto px-4">
                  {countries.map(([c, { n, worst }], i) => (
                    <li key={c} className="text-[13px]">
                      <div className="mb-1 flex justify-between"><span className="truncate text-fg-dim">{c}</span><span className="font-mono text-muted-foreground">{n}</span></div>
                      <div className="h-1 rounded-full bg-panel-2">
                        <motion.div className="h-full rounded-full" style={{ background: SEV_VAR[worst] }}
                          initial={{ width: 0 }} animate={{ width: `${(n / maxCountry) * 100}%` }}
                          transition={{ delay: 0.3 + i * 0.04, duration: 0.7, ease: [0.22, 1, 0.36, 1] }} />
                      </div>
                    </li>
                  ))}
                </ul>
              </Card>
              <Card className="gap-3 py-4">
                <div className="flex items-center gap-2 px-4 text-[11px] font-semibold tracking-[0.09em] text-faint uppercase">
                  <span className="size-1.5 animate-pulse rounded-full bg-record" />Worst first
                </div>
                <ul className="max-h-[260px] space-y-1 overflow-y-auto px-2">
                  {points.slice().reverse().slice(0, 30).map((p, i) => (
                    <motion.li key={p.host} initial={{ opacity: 0, x: 8 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: 0.4 + i * 0.03 }}>
                      <button type="button" onClick={() => focus(p)} onPointerEnter={() => setHover(p)} onPointerLeave={() => setHover(null)}
                        className={cn("flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[12.5px] transition hover:bg-panel-2",
                          active?.host === p.host && "bg-panel-2")}>
                        <span className="size-2 shrink-0 rounded-full" style={{ background: SEV_VAR[p.max_severity] }} />
                        <span className="font-mono text-fg-dim">{p.host}</span>
                        <span className="ml-auto truncate text-faint">{p.country}</span>
                      </button>
                    </motion.li>
                  ))}
                </ul>
              </Card>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function Hud({ icon: Icon, label, value, tone }: { icon: typeof Globe2; label: string; value: number; tone?: string }) {
  return (
    <Card className="relative gap-0 overflow-hidden py-3.5">
      <div className="flex items-center gap-3 px-4">
        <div className="grid size-9 place-items-center rounded-lg bg-panel-2"><Icon className={cn("size-4", tone ?? "text-brand")} /></div>
        <div>
          <div className={cn("text-xl leading-none font-semibold", tone)}><CountUp to={value} duration={1} /></div>
          <div className="mt-1 text-[12px] text-muted-foreground">{label}</div>
        </div>
      </div>
    </Card>
  );
}

function Corners() {
  const c = "pointer-events-none absolute z-10 size-5 border-brand/60";
  return (
    <>
      <span className={cn(c, "top-2 left-2 rounded-tl border-t border-l")} />
      <span className={cn(c, "top-2 right-2 rounded-tr border-t border-r")} />
      <span className={cn(c, "bottom-2 left-2 rounded-bl border-b border-l")} />
      <span className={cn(c, "right-2 bottom-2 rounded-br border-r border-b")} />
    </>
  );
}
