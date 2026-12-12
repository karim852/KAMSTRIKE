import { motion } from "motion/react";
import {
  ArrowRight, Bug, Cctv, FileCheck2, Fingerprint, Flame, Gauge, KeyRound, Plus, Radar,
  ShieldCheck, Target, Timer, Video, WifiOff,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import CountUp from "@/components/reactbits/CountUp";
import DecryptedText from "@/components/reactbits/DecryptedText";
import ShinyText from "@/components/reactbits/ShinyText";
import SpotlightCard from "@/components/reactbits/SpotlightCard";
import { HistoryArea, RankedBars, Ring } from "@/components/charts";
import { EmptyState, SEV_VAR, SeverityBadge } from "@/components/kit";
import { SEVERITIES, useApi, type Exploit, type Overview as OverviewData } from "@/lib/api";
import { useApp } from "@/lib/context";
import { duration, nf, pct, shortDate } from "@/lib/format";
import { navigate } from "@/lib/router";

const rise = (i: number) => ({
  initial: { opacity: 0, y: 12 }, animate: { opacity: 1, y: 0 },
  transition: { duration: 0.45, delay: 0.05 * i, ease: [0.22, 1, 0.36, 1] as const },
});

export default function Overview() {
  const { meta, openNewScan } = useApp();
  const ov = useApi<OverviewData>("/api/overview", { pollMs: 30000 });
  const ex = useApi<Exploit[]>("/api/exploits");
  const o = ov.data;
  const hasScans = !!o && o.scans > 0;
  const wild = (ex.data || []).filter((e) => e.wild);

  const capabilities = meta ? [
    { n: meta.counts.vendors, l: "vendors fingerprinted", icon: Fingerprint },
    { n: meta.counts.kb_entries, l: "exploits & checks", icon: Bug },
    { n: meta.counts.cves, l: "CVEs covered", icon: Target },
    { n: meta.counts.credentials, l: "factory credentials", icon: KeyRound },
    { n: meta.templates.count, l: "bundled templates", icon: FileCheck2 },
  ] : [];

  return (
    <div className="space-y-6">
      {/* ------------------------------------------------------------- hero */}
      <motion.div {...rise(0)}>
        <SpotlightCard className="px-6 py-8 md:px-10 md:py-10">
          <div aria-hidden="true" className="bg-grid pointer-events-none absolute inset-0" />
          <div aria-hidden="true" className="pointer-events-none absolute -top-32 -right-24 size-[420px] rounded-full bg-brand/10 blur-[110px]" />
          <div className="relative grid gap-8 lg:grid-cols-[1.25fr_1fr] lg:items-center">
            <div>
              <div className="mb-4 flex items-center gap-2 text-[12px] font-medium tracking-[0.14em] uppercase">
                <span className="size-1.5 rounded-full bg-brand shadow-[0_0_10px_var(--accent-brand)]" />
                <ShinyText text="Camera · NVR · DVR exploitation" />
              </div>
              <h1 className="text-3xl leading-[1.1] font-semibold tracking-tight md:text-[42px]">
                <DecryptedText text="Know the device" /><br />
                <span className="text-muted-foreground">before you touch it.</span>
              </h1>
              <p className="mt-4 max-w-xl text-[15px] leading-relaxed text-fg-dim">
                KamStrike works out vendor, model, firmware and web stack from HTTP, RTSP and ONVIF,
                then runs only what that device is actually exposed to. Every finding carries its
                evidence; anything it could not prove is labelled unverified.
              </p>
              <div className="mt-5 flex flex-wrap gap-2">
                <Badge variant="ok"><WifiOff />Runs offline</Badge>
                <Badge variant="ok"><KeyRound />No API key</Badge>
                <Badge variant="ok"><ShieldCheck />Read-only by default</Badge>
                <Badge variant="ok"><FileCheck2 />Evidence on every finding</Badge>
              </div>
              <div className="mt-7 flex flex-wrap gap-3">
                <Button size="lg" onClick={openNewScan}><Plus />New scan</Button>
                <Button size="lg" variant="outline" onClick={() => navigate("exploits")}>Browse exploits<ArrowRight /></Button>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-2">
              {capabilities.length ? capabilities.map(({ n, l, icon: Icon }, i) => (
                <motion.div key={l} {...rise(i + 1)}
                  className={`rounded-xl border bg-panel-2/70 p-4 backdrop-blur ${i === 0 ? "col-span-2 sm:col-span-1 lg:col-span-2" : ""}`}>
                  <Icon className="mb-3 size-4 text-brand" />
                  <div className="text-3xl font-semibold tracking-tight"><CountUp to={n} /></div>
                  <div className="mt-0.5 text-[12.5px] text-muted-foreground">{l}</div>
                </motion.div>
              )) : Array.from({ length: 5 }, (_, i) => <Skeleton key={i} className="h-[104px]" />)}
            </div>
          </div>
        </SpotlightCard>
      </motion.div>

      {/* ------------------------------------------------------- results KPIs */}
      <div className="flex items-end justify-between">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">Results on this machine</h2>
          <p className="text-sm text-muted-foreground">
            {hasScans ? `Summed across ${nf.format(o!.scans)} scan${o!.scans === 1 ? "" : "s"} in the results folder.` : "Run a scan and its results show up here."}
          </p>
        </div>
        {hasScans && <Button variant="ghost" size="sm" onClick={() => navigate("scans")}>All scans<ArrowRight /></Button>}
      </div>

      {ov.loading && !o ? (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">{Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-[132px] rounded-xl" />)}</div>
      ) : !hasScans ? (
        <EmptyState icon={<Radar />} title="No scans yet"
          action={<Button onClick={openNewScan}><Plus />Run your first scan</Button>}>
          Point KamStrike at a camera, a recorder or a subnet. From a terminal:
          <code className="mt-2 block rounded-md bg-panel-2 px-3 py-2 font-mono text-[12px] text-fg-dim">python3 kamstrike.py 192.168.1.0/24</code>
        </EmptyState>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Kpi i={0} icon={Flame} tone="text-critical" value={o!.by_severity.critical + o!.by_severity.high}
              label="Critical & high findings"
              foot={<><b className="text-critical">{nf.format(o!.by_severity.critical)}</b> critical · <b className="text-high">{nf.format(o!.by_severity.high)}</b> high</>} />
            <Kpi i={1} icon={Cctv} value={o!.totals.devices_identified} label="Devices identified"
              foot={<>{nf.format(o!.totals.hosts_responding)} responding of {nf.format(o!.totals.hosts_scanned)} scanned</>} />
            <Kpi i={2} icon={KeyRound} value={o!.totals.credentials_found} label="Credentials recovered"
              foot={<>{nf.format(o!.totals.login_surfaces)} login surfaces mapped</>} />
            <Kpi i={3} icon={Video} value={o!.totals.streams_found} label="Live streams opened"
              foot={<>{nf.format(o!.totals.stream_leads)} more media leads to try</>} />
          </div>

          {/* ------------------------------------------------------ quality */}
          <div className="grid gap-4 lg:grid-cols-3">
            <Card><CardContent>
              <Ring value={o!.rates.identification} label="Identification rate"
                sub={`${nf.format(o!.totals.devices_identified)} of ${nf.format(o!.totals.hosts_responding)} responding hosts got a vendor.`} />
            </CardContent></Card>
            <Card><CardContent>
              <Ring value={o!.rates.evidence} label="Proven with evidence"
                sub={`${nf.format(o!.totals.findings_confirmed)} of ${nf.format(o!.totals.findings_total)} findings were exercised and confirmed.`} />
            </CardContent></Card>
            <Card><CardContent className="flex h-full items-center gap-5">
              <div className="grid size-[104px] shrink-0 place-items-center rounded-full border-8 border-panel-3">
                <Timer className="size-7 text-brand" />
              </div>
              <div>
                <div className="font-medium">Speed</div>
                <div className="mt-1 text-2xl font-semibold tracking-tight">{duration(o!.speed.median_sec_per_host)}<span className="text-sm font-normal text-muted-foreground"> / host</span></div>
                <div className="text-[13px] text-muted-foreground">Median scan {duration(o!.speed.median_scan_sec)} · fastest {duration(o!.speed.fastest_scan_sec)}</div>
              </div>
            </CardContent></Card>
          </div>

          {/* ------------------------------------------------------- charts */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader><CardTitle>Severity mix</CardTitle><CardDescription>All findings by severity</CardDescription></CardHeader>
              <CardContent>
                <SeverityBars counts={o!.by_severity} />
              </CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>Findings by engine</CardTitle><CardDescription>Which part of KamStrike found what</CardDescription></CardHeader>
              <CardContent>
                {o!.sources.length ? <RankedBars data={o!.sources} unit="findings" /> : <Muted>No findings yet.</Muted>}
              </CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>Vendors in the field</CardTitle><CardDescription>Devices per vendor, top 10</CardDescription></CardHeader>
              <CardContent>
                {o!.vendors.length ? <RankedBars data={o!.vendors} unit="devices" /> : <Muted>No devices yet.</Muted>}
              </CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>Scan history</CardTitle><CardDescription>Findings per scan, oldest to newest</CardDescription></CardHeader>
              <CardContent>
                <HistoryArea data={o!.history.map((h) => ({ ...h, label: h.label || (h.started_at ? shortDate(h.started_at) : h.id) }))} />
              </CardContent>
            </Card>
          </div>
        </>
      )}

      {/* ---------------------------------------------- method + intel */}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader><CardTitle>How a scan earns its findings</CardTitle>
            <CardDescription>Fingerprint first, then test only what applies, then prove it.</CardDescription></CardHeader>
          <CardContent>
            <ol className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {[
                { icon: Radar, t: "Discover", d: "Async port sweep tuned for camera, NVR and DVR services." },
                { icon: Fingerprint, t: "Fingerprint", d: "Vendor, model, firmware and web stack from HTTP, RTSP and ONVIF." },
                { icon: Target, t: "Plan & verify", d: "Only the checks, templates and credentials that apply to that device." },
                { icon: FileCheck2, t: "Prove", d: "Evidence attached; unproven matches are labelled unverified." },
              ].map(({ icon: Icon, t, d }, i) => (
                <li key={t} className="relative rounded-lg border bg-panel-2/60 p-4">
                  <div className="mb-3 flex items-center justify-between">
                    <Icon className="size-4 text-brand" />
                    <span className="font-mono text-[11px] text-faint">0{i + 1}</span>
                  </div>
                  <div className="font-medium">{t}</div>
                  <p className="mt-1 text-[13px] leading-snug text-muted-foreground">{d}</p>
                </li>
              ))}
            </ol>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><Gauge className="size-4 text-record" />Exploited in the wild</CardTitle>
            <CardDescription>{wild.length ? `${wild.length} entries in the knowledge base are being used by attackers today.` : "Knowledge-base entries flagged as actively exploited."}</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="divide-y divide-line-soft">
              {wild.slice(0, 6).map((e) => (
                <li key={e.id} className="flex items-center gap-3 py-2 text-sm">
                  <SeverityBadge severity={e.severity} />
                  <span className="min-w-0 flex-1 truncate text-fg-dim" title={e.title}>{e.title}</span>
                  <span className="shrink-0 font-mono text-[11.5px] text-faint">{e.cves[0] || ""}</span>
                </li>
              ))}
              {!wild.length && <li className="py-2"><Skeleton className="h-6" /></li>}
            </ul>
            {wild.length > 6 && <Button variant="link" className="mt-2 px-0" onClick={() => navigate("exploits")}>See all {wild.length}<ArrowRight /></Button>}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function Kpi({ i, icon: Icon, value, label, foot, tone }: {
  i: number; icon: typeof Flame; value: number; label: string; foot: React.ReactNode; tone?: string;
}) {
  return (
    <motion.div {...rise(i)}>
      <SpotlightCard className="h-full p-5">
        <div className="flex items-center justify-between text-[13px] text-muted-foreground">
          {label}<Icon className={`size-4 ${tone ?? "text-brand"}`} />
        </div>
        <div className="mt-3 text-[34px] leading-none font-semibold tracking-tight"><CountUp to={value} /></div>
        <div className="mt-3 text-[12.5px] text-muted-foreground">{foot}</div>
      </SpotlightCard>
    </motion.div>
  );
}

function SeverityBars({ counts }: { counts: Record<string, number> }) {
  const max = Math.max(1, ...SEVERITIES.map((s) => counts[s] || 0));
  return (
    <ul className="space-y-3">
      {SEVERITIES.map((s) => (
        <li key={s} className="grid grid-cols-[84px_1fr_44px] items-center gap-3">
          <SeverityBadge severity={s} />
          <div className="h-5 rounded-r bg-panel-2">
            <motion.div className="h-full rounded-r" style={{ background: SEV_VAR[s] }}
              initial={{ width: 0 }} animate={{ width: `${((counts[s] || 0) / max) * 100}%` }}
              transition={{ duration: 0.8, ease: [0.22, 1, 0.36, 1] }} />
          </div>
          <span className="text-right font-mono text-sm text-fg-dim">{nf.format(counts[s] || 0)}</span>
        </li>
      ))}
      <li className="pt-1 text-[12.5px] text-muted-foreground">
        {pct((counts.critical + counts.high) / Math.max(1, SEVERITIES.reduce((n, s) => n + (counts[s] || 0), 0)))} of findings are critical or high.
      </li>
    </ul>
  );
}

const Muted = ({ children }: { children: React.ReactNode }) => <p className="py-6 text-center text-sm text-muted-foreground">{children}</p>;
