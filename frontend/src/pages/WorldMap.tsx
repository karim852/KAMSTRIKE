import { useMemo, useRef, useState } from "react";
import { geoEqualEarth, geoGraticule10, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { Topology, GeometryCollection } from "topojson-specification";
import type { FeatureCollection } from "geojson";
import countries110 from "world-atlas/countries-110m.json";
import { Globe2, MapPin, Minus, Plus, RotateCcw } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { EmptyState, PageHeader, SEV_VAR, SeverityBadge } from "@/components/kit";
import { SEV_RANK, SEVERITIES, useApi, type Severity } from "@/lib/api";
import { nf } from "@/lib/format";
import { navigate } from "@/lib/router";
import { useApp } from "@/lib/context";

interface Point {
  host: string; scan: string; lat: number; lon: number; location: string; country: string; org: string;
  vendor: string; model: string; device_type: string; max_severity: Severity; findings: number;
}

const W = 960, H = 500;
const topo = countries110 as unknown as Topology<{ countries: GeometryCollection }>;
const land = feature(topo, topo.objects.countries) as unknown as FeatureCollection;
const projection = geoEqualEarth().fitExtent([[8, 8], [W - 8, H - 8]], { type: "Sphere" } as never);
const path = geoPath(projection);
const graticule = geoGraticule10();

/**
 * Where the devices from your own scans are. Positions come from KamStrike's optional
 * geolocation stage; the map geometry is bundled, so nothing is fetched to draw it.
 */
export default function WorldMap() {
  const { openNewScan } = useApp();
  const { data, loading } = useApi<Point[]>("/api/map", { pollMs: 30000 });
  const [hidden, setHidden] = useState<Set<Severity>>(new Set());
  const [active, setActive] = useState<Point | null>(null);
  const [view, setView] = useState({ k: 1, x: 0, y: 0 });
  const drag = useRef<{ x: number; y: number } | null>(null);

  const points = useMemo(() => (data || [])
    .filter((p) => !hidden.has(p.max_severity))
    .sort((a, b) => SEV_RANK[a.max_severity] - SEV_RANK[b.max_severity]), [data, hidden]);

  const byCountry = useMemo(() => {
    const m = new Map<string, { n: number; worst: Severity }>();
    for (const p of data || []) {
      const key = p.country || "Unknown";
      const cur = m.get(key) || { n: 0, worst: "info" as Severity };
      cur.n += 1;
      if (SEV_RANK[p.max_severity] > SEV_RANK[cur.worst]) cur.worst = p.max_severity;
      m.set(key, cur);
    }
    return [...m.entries()].sort((a, b) => b[1].n - a[1].n);
  }, [data]);

  const zoom = (f: number) => setView((v) => {
    const k = Math.min(8, Math.max(1, v.k * f));
    return k === 1 ? { k, x: 0, y: 0 } : { k, x: v.x * (k / v.k), y: v.y * (k / v.k) };
  });

  const total = data?.length ?? 0;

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
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_300px]">
          <Card className="relative gap-0 overflow-hidden py-0">
            <div className="absolute top-3 left-3 z-10 flex flex-wrap gap-3 rounded-lg border bg-panel/85 px-3 py-2 backdrop-blur">
              {SEVERITIES.map((s) => (
                <Label key={s} className="cursor-pointer text-[12px] capitalize">
                  <Checkbox checked={!hidden.has(s)} onCheckedChange={(c) => setHidden((h) => {
                    const n = new Set(h); if (c) n.delete(s); else n.add(s); return n;
                  })} />
                  <span className="size-2 rounded-full" style={{ background: SEV_VAR[s] }} />{s}
                </Label>
              ))}
            </div>
            <div className="absolute top-3 right-3 z-10 flex flex-col gap-1">
              <Button size="icon" variant="outline" aria-label="Zoom in" onClick={() => zoom(1.6)}><Plus /></Button>
              <Button size="icon" variant="outline" aria-label="Zoom out" onClick={() => zoom(1 / 1.6)}><Minus /></Button>
              <Button size="icon" variant="outline" aria-label="Reset view" onClick={() => setView({ k: 1, x: 0, y: 0 })}><RotateCcw /></Button>
            </div>
            <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto w-full touch-none select-none bg-[radial-gradient(ellipse_at_center,#07130f_0%,#000_70%)]"
              role="img" aria-label={`World map with ${points.length} devices`}
              onPointerDown={(e) => { if (view.k > 1) drag.current = { x: e.clientX, y: e.clientY }; }}
              onPointerMove={(e) => {
                if (!drag.current) return;
                const rect = (e.currentTarget as SVGSVGElement).getBoundingClientRect();
                const s = W / rect.width;
                const dx = (e.clientX - drag.current.x) * s, dy = (e.clientY - drag.current.y) * s;
                drag.current = { x: e.clientX, y: e.clientY };
                setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
              }}
              onPointerUp={() => { drag.current = null; }} onPointerLeave={() => { drag.current = null; }}
              onWheel={(e) => zoom(e.deltaY < 0 ? 1.25 : 0.8)}>
              <g transform={`translate(${W / 2 + view.x} ${H / 2 + view.y}) scale(${view.k}) translate(${-W / 2} ${-H / 2})`}
                style={{ cursor: view.k > 1 ? "grab" : "default" }}>
                <path d={path({ type: "Sphere" } as never) || ""} fill="#03080a" stroke="var(--line)" strokeWidth={1 / view.k} />
                <path d={path(graticule) || ""} fill="none" stroke="var(--line-soft)" strokeWidth={0.5 / view.k} />
                {land.features.map((f, i) => (
                  <path key={i} d={path(f) || ""} fill="#0f1a1c" stroke="#1d2b30" strokeWidth={0.5 / view.k} />
                ))}
                {points.map((p) => {
                  const xy = projection([p.lon, p.lat]);
                  if (!xy) return null;
                  const r = (3.5 + Math.min(5, Math.sqrt(p.findings) * 1.4)) / Math.sqrt(view.k);
                  const color = SEV_VAR[p.max_severity];
                  const isActive = active?.host === p.host;
                  return (
                    <g key={p.host} transform={`translate(${xy[0]} ${xy[1]})`} className="cursor-pointer"
                      onClick={(e) => { e.stopPropagation(); setActive(p); }}
                      tabIndex={0} role="button" aria-label={`${p.host}, ${p.vendor || "unidentified"}, ${p.max_severity}`}
                      onKeyDown={(e) => { if (e.key === "Enter") setActive(p); }}>
                      {p.max_severity === "critical" && (
                        <circle r={r} fill="none" stroke={color} strokeWidth={1.5 / view.k} className="origin-center animate-ping" style={{ transformBox: "fill-box" }} />
                      )}
                      <circle r={r * 2.4} fill={color} opacity={0.12} />
                      <circle r={r} fill={color} stroke={isActive ? "#fff" : "#000"} strokeWidth={(isActive ? 2 : 1.5) / view.k} />
                    </g>
                  );
                })}
              </g>
            </svg>
            {active && (
              <div className="absolute right-3 bottom-3 left-3 z-10 flex flex-wrap items-center gap-x-5 gap-y-2 rounded-lg border bg-panel/90 p-3 text-sm backdrop-blur sm:left-auto sm:w-[380px]">
                <div className="flex w-full items-center gap-2">
                  <MapPin className="size-4 text-brand" />
                  <span className="font-mono font-medium">{active.host}</span>
                  <SeverityBadge severity={active.max_severity} className="ml-auto" />
                </div>
                <div className="text-fg-dim">{[active.vendor, active.model].filter(Boolean).join(" ") || "Unidentified"}</div>
                <div className="text-muted-foreground">{active.location || active.country}</div>
                {active.org && <div className="text-muted-foreground">{active.org}</div>}
                <div className="flex w-full items-center gap-2">
                  <Badge variant="secondary">{nf.format(active.findings)} findings</Badge>
                  <Button size="sm" variant="outline" className="ml-auto" onClick={() => navigate("scans", active.scan)}>Open scan</Button>
                  <Button size="sm" variant="ghost" onClick={() => setActive(null)}>Close</Button>
                </div>
              </div>
            )}
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>By country</CardTitle>
              <CardDescription>{nf.format(total)} geolocated device{total === 1 ? "" : "s"}</CardDescription>
            </CardHeader>
            <CardContent className="max-h-[440px] overflow-y-auto">
              <ul className="divide-y divide-line-soft">
                {byCountry.map(([c, { n, worst }]) => (
                  <li key={c} className="flex items-center gap-3 py-2 text-sm">
                    <span className="size-2 shrink-0 rounded-full" style={{ background: SEV_VAR[worst] }} title={`worst: ${worst}`} />
                    <span className="flex-1 truncate text-fg-dim">{c}</span>
                    <span className="font-mono text-muted-foreground">{nf.format(n)}</span>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
