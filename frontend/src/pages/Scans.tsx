import { useEffect, useMemo, useState } from "react";
import { Check, Download, FileText, Loader2, Plus, Radar, RefreshCw, Search, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, NativeSelect } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import CountUp from "@/components/reactbits/CountUp";
import { DetailSheet, type Detail } from "@/components/details";
import { ConfidenceBadge, EmptyState, KV, PageHeader, rowProps, SeverityBadge, sortBy, SortHead, type SortState } from "@/components/kit";
import { SEV_RANK, useApi, type Device, type Report, type ScanStatus, type Severity } from "@/lib/api";
import { useApp } from "@/lib/context";
import { ago, duration, localTime, nf } from "@/lib/format";
import { navigate } from "@/lib/router";
import { cn } from "@/lib/utils";

export default function Scans({ scanId }: { scanId?: string }) {
  const { scans, reloadScans, openNewScan } = useApp();
  const selected = scanId || scans[0]?.id;

  useEffect(() => { if (!scanId && scans[0]) navigate("scans", scans[0].id); }, [scanId, scans]);

  return (
    <div>
      <PageHeader title="Scans" description="Every run on this machine, newest first. Pick one to see its devices and findings."
        actions={<>
          <Button variant="outline" size="sm" onClick={reloadScans}><RefreshCw />Refresh</Button>
          <Button size="sm" onClick={openNewScan}><Plus />New scan</Button>
        </>} />
      {scans.length === 0 ? (
        <EmptyState icon={<Radar />} title="No scans yet" action={<Button onClick={openNewScan}><Plus />Run your first scan</Button>}>
          Results from the CLI land here too, as long as they are written to the dashboard's results folder.
        </EmptyState>
      ) : (
        <div className="grid items-start gap-5 lg:grid-cols-[280px_minmax(0,1fr)]">
          <nav aria-label="Scans" className="flex max-h-[calc(100vh-180px)] flex-col gap-2 overflow-y-auto pr-1 lg:sticky lg:top-6">
            {scans.map((s) => {
              const sev = s.stats?.by_severity || {};
              const active = s.id === selected;
              return (
                <a key={s.id} href={`#/scans/${encodeURIComponent(s.id)}`} aria-current={active ? "true" : undefined}
                  className={cn("rounded-lg border bg-card px-3.5 py-3 transition-colors hover:bg-panel-2",
                    active && "border-brand-dim bg-panel-2 shadow-[inset_2px_0_0_var(--accent-brand)]")}>
                  <div className="flex items-center gap-2 text-[13px] font-medium">
                    <StateDot state={s.state} />
                    <span className="truncate">{s.run?.label || s.id}</span>
                  </div>
                  <div className="mt-1 truncate font-mono text-[11.5px] text-faint">{(s.run?.targets || s.targets || []).join(", ") || "—"}</div>
                  <div className="mt-2 flex items-center gap-1.5 text-[11.5px] text-muted-foreground">
                    {s.state === "running" ? <span className="text-medium">running…</span> : <>
                      {!!sev.critical && <Badge className="bg-critical/15 text-critical border-critical/30">{sev.critical} critical</Badge>}
                      {!!sev.high && <Badge className="bg-high/15 text-high border-high/30">{sev.high} high</Badge>}
                      {!sev.critical && !sev.high && <span>{nf.format(s.stats?.findings_total ?? 0)} findings</span>}
                    </>}
                    <span className="ml-auto">{ago(s.started_at)}</span>
                  </div>
                </a>
              );
            })}
          </nav>
          {selected && <ScanDetail key={selected} id={selected} state={scans.find((s) => s.id === selected)?.state} onDone={reloadScans} />}
        </div>
      )}
    </div>
  );
}

function StateDot({ state }: { state: string }) {
  return <span className={cn("size-2 shrink-0 rounded-full",
    state === "running" && "animate-pulse bg-medium", state === "complete" && "bg-brand", state === "failed" && "bg-critical")} />;
}

/* ---------------------------------------------------------------- one scan */
function ScanDetail({ id, state, onDone }: { id: string; state?: string; onDone: () => void }) {
  const running = state === "running";
  const report = useApi<Report & { state?: string; error?: string }>(`/api/scans/${encodeURIComponent(id)}`, { pollMs: running ? 3000 : undefined });
  const status = useApi<ScanStatus>(running ? `/api/scans/${encodeURIComponent(id)}/status` : null, { pollMs: running ? 2000 : undefined });
  const [detail, setDetail] = useState<Detail>(null);

  useEffect(() => { if (status.data && status.data.state !== "running") { onDone(); report.reload(); } },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [status.data?.state]);

  if (report.loading && !report.data) return <Skeleton className="h-[480px] rounded-xl" />;
  const r = report.data;
  if (!r?.devices) {
    return running || status.data ? <RunningScan status={status.data} /> : (
      <Card><CardContent className="text-sm text-critical">{r?.error || report.error || "This scan has no report."}</CardContent></Card>
    );
  }

  const st = r.stats || {}, sev = st.by_severity || {};
  const enc = encodeURIComponent(id);
  return (
    <div className="min-w-0 space-y-5">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Hero label="Critical" value={sev.critical || 0} tone="text-critical" sub={`${sev.high || 0} high · ${sev.medium || 0} medium`} />
        <Hero label="Devices identified" value={st.devices_identified || 0} sub={`${st.hosts_responding || 0} responding of ${st.hosts_scanned || 0}`} />
        <Hero label="Credentials" value={st.credentials_found || 0} sub={`${st.login_surfaces || 0} login surfaces`} />
        <Hero label="Live media" value={st.streams_found || 0} sub={`${st.stream_leads || 0} leads · ${st.screenshots || 0} screenshots`} />
      </div>

      <div className="grid min-w-0 items-start gap-5 2xl:grid-cols-[minmax(0,1fr)_300px]">
        <Tabs defaultValue="findings">
          <TabsList>
            <TabsTrigger value="findings">Findings <Badge variant="secondary">{st.findings_total ?? 0}</Badge></TabsTrigger>
            <TabsTrigger value="devices">Devices <Badge variant="secondary">{r.devices.filter((d) => d.open_ports?.length).length}</Badge></TabsTrigger>
          </TabsList>
          <TabsContent value="findings"><FindingsTable devices={r.devices} onOpen={setDetail} /></TabsContent>
          <TabsContent value="devices"><DevicesTable devices={r.devices} onOpen={setDetail} /></TabsContent>
        </Tabs>

        <Card className="h-fit">
          <CardHeader><CardTitle>Run record</CardTitle></CardHeader>
          <CardContent className="space-y-5">
            <KV rows={[
              ["operator", r.run?.operator], ["label", r.run?.label || "—"],
              ["targets", <span className="font-mono text-[12px]">{(r.run?.targets || []).join(", ")}</span>],
              ["hosts", nf.format(r.run?.target_count ?? st.hosts_scanned ?? 0)],
              ["started", localTime(r.started_at)], ["duration", duration(r.duration_sec)],
              ["launched from", r.run?.launched_from || "—"],
            ]} />
            <div className="grid grid-cols-2 gap-2">
              {["report.html", "report.md", "findings.csv", "run.json"].map((f) => (
                <Button key={f} asChild variant="outline" size="sm" className="justify-start">
                  <a href={`/api/scans/${enc}/${f}`} target="_blank" rel="noreferrer">{f.endsWith(".html") ? <FileText /> : <Download />}{f}</a>
                </Button>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
      <DetailSheet detail={detail} onClose={() => setDetail(null)} />
    </div>
  );
}

function Hero({ label, value, sub, tone }: { label: string; value: number; sub: string; tone?: string }) {
  return (
    <Card className="gap-2 py-4">
      <CardContent>
        <div className="text-[12.5px] text-muted-foreground">{label}</div>
        <div className={cn("mt-1 text-3xl font-semibold tracking-tight", tone)}><CountUp to={value} duration={0.8} /></div>
        <div className="mt-1 text-[12px] text-faint">{sub}</div>
      </CardContent>
    </Card>
  );
}

/* ----------------------------------------------------------- running scan */
const STAGES = [
  { key: "portscan-done", label: "Discover" },
  { key: "fingerprint-done", label: "Fingerprint" },
  { key: "checks-done", label: "Checks" },
  { key: "templates-done", label: "Templates" },
];

function RunningScan({ status }: { status: ScanStatus | null }) {
  const [showLog, setShowLog] = useState(false);
  const events = status?.progress || [];
  const seen = new Set(events.map((e) => e.stage));
  const start = events.find((e) => e.stage === "start");
  const total = Number(start?.hosts || 0);
  const scanned = Math.max(0, ...events.filter((e) => e.stage === "host-scanned").map((e) => Number(e.done) || 0));
  const doneStages = STAGES.filter((s) => seen.has(s.key)).length;
  const pctDone = status?.state === "complete" ? 100
    : Math.round(((total ? scanned / total : 0) * 0.4 + (doneStages / STAGES.length) * 0.6) * 100);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Loader2 className="size-4 animate-spin text-brand" />Scan in progress</CardTitle>
      </CardHeader>
      <CardContent className="space-y-6">
        {status?.error && <p className="text-sm text-critical">{status.error}</p>}
        <div>
          <div className="mb-2 flex justify-between text-sm"><span className="text-muted-foreground">{total ? `${scanned} of ${total} hosts swept` : "Starting…"}</span><span className="font-mono">{pctDone}%</span></div>
          <Progress value={pctDone} />
        </div>
        <ol className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {STAGES.map((s, i) => {
            const done = seen.has(s.key);
            const current = !done && i === doneStages;
            return (
              <li key={s.key} className={cn("flex items-center gap-2 rounded-lg border px-3 py-2.5 text-sm",
                done && "border-brand-dim/60 text-foreground", current && "border-medium/50", !done && !current && "text-faint")}>
                <span className={cn("grid size-5 place-items-center rounded-full text-[11px]",
                  done ? "bg-brand text-brand-ink" : current ? "bg-medium/20 text-medium" : "bg-panel-3")}>
                  {done ? <Check className="size-3" strokeWidth={3} /> : current ? <Loader2 className="size-3 animate-spin" /> : i + 1}
                </span>
                {s.label}
              </li>
            );
          })}
        </ol>
        <div>
          <Button variant="ghost" size="sm" onClick={() => setShowLog((v) => !v)}>{showLog ? "Hide" : "Show"} engine log</Button>
          {showLog && (
            <div className="mt-2 max-h-64 overflow-auto rounded-lg border bg-panel-2 p-3 font-mono text-[11.5px] text-muted-foreground">
              {events.slice(-40).reverse().map((e, i) => (
                <div key={i}><span className="text-brand">{e.stage}</span>{" "}
                  {Object.entries(e).filter(([k]) => k !== "stage" && k !== "at").map(([k, v]) => `${k}=${v}`).join(" ")}</div>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

/* ------------------------------------------------------------------ tables */
function Filters({ children }: { children: React.ReactNode }) {
  return <div className="mb-3 flex flex-wrap items-center gap-2">{children}</div>;
}
function SearchBox({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
      <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint" />
      <Input value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} className="pl-8" aria-label={placeholder} />
      {value && <button type="button" aria-label="Clear" onClick={() => onChange("")} className="absolute top-1/2 right-2 -translate-y-1/2 text-faint hover:text-foreground"><X className="size-4" /></button>}
    </div>
  );
}

function FindingsTable({ devices, onOpen }: { devices: Device[]; onOpen: (d: Detail) => void }) {
  const [q, setQ] = useState("");
  const [conf, setConf] = useState("");
  const [showInfo, setShowInfo] = useState(false);
  const [sort, setSort] = useState<SortState>({ key: "severity", dir: -1 });
  const all = useMemo(() => devices.flatMap((d) => (d.findings || []).map((f) => ({ f, d }))), [devices]);
  const infoCount = all.filter(({ f }) => f.severity === "info").length;
  const rows = sortBy(all.filter(({ f }) => {
    if (!showInfo && f.severity === "info" && !q) return false;
    if (conf && (conf === "confirmed" ? f.confidence !== "confirmed" : f.confidence === "confirmed")) return false;
    return !q || [f.title, f.host, f.cve.join(" "), f.source].join(" ").toLowerCase().includes(q.toLowerCase());
  }), sort, ({ f }, k) => (k === "severity" ? SEV_RANK[f.severity] * 10 + (f.confidence === "confirmed" ? 1 : 0) : (f as unknown as Record<string, unknown>)[k]));

  return (
    <Card className="gap-0 py-4">
      <CardContent>
        <Filters>
          <SearchBox value={q} onChange={setQ} placeholder="Filter title, CVE, host…" />
          <NativeSelect value={conf} onChange={(e) => setConf(e.target.value)} className="w-auto" aria-label="Confidence">
            <option value="">Any confidence</option><option value="confirmed">Confirmed only</option><option value="possible">Unverified only</option>
          </NativeSelect>
          {infoCount > 0 && <Button variant="ghost" size="sm" onClick={() => setShowInfo((v) => !v)}>{showInfo ? "Hide" : "Show"} {infoCount} info</Button>}
        </Filters>
        <div className="max-h-[62vh] overflow-auto">
          <Table>
            <TableHeader><TableRow>
              <SortHead k="severity" sort={sort} onSort={setSort}>Severity</SortHead>
              <SortHead k="title" sort={sort} onSort={setSort}>Finding</SortHead>
              <SortHead k="host" sort={sort} onSort={setSort}>Host</SortHead>
              <TableHead>Proof</TableHead>
            </TableRow></TableHeader>
            <TableBody>
              {rows.map(({ f, d }, i) => (
                <TableRow key={i} {...rowProps(() => onOpen({ kind: "finding", finding: f, device: d }))}
                  style={{ boxShadow: `inset 2px 0 0 var(--${f.severity})` }}>
                  <TableCell><SeverityBadge severity={f.severity} /></TableCell>
                  <TableCell className="min-w-[240px]">
                    <div className="text-fg-dim">{f.title.replace(/^\[unverified\]\s*/i, "")}</div>
                    <div className="font-mono text-[11px] text-faint">{f.source}{f.cve.length > 0 && <span className="text-muted-foreground"> · {f.cve.join(", ")}</span>}</div>
                  </TableCell>
                  <TableCell className="font-mono text-[12.5px] whitespace-nowrap">{f.host}{f.port ? `:${f.port}` : ""}</TableCell>
                  <TableCell><ConfidenceBadge confidence={f.confidence} /></TableCell>
                </TableRow>
              ))}
              {!rows.length && <TableRow><TableCell colSpan={4} className="py-10 text-center text-muted-foreground">No findings match.</TableCell></TableRow>}
            </TableBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}

function DevicesTable({ devices, onOpen }: { devices: Device[]; onOpen: (d: Detail) => void }) {
  const [q, setQ] = useState("");
  const [minSev, setMinSev] = useState<"" | Severity>("");
  const [sort, setSort] = useState<SortState>({ key: "max_severity", dir: -1 });
  const rows = sortBy(devices.filter((d) => d.open_ports?.length).filter((d) => {
    if (minSev && SEV_RANK[d.max_severity] < SEV_RANK[minSev]) return false;
    return !q || [d.host, d.vendor, d.model, d.firmware, d.device_type].join(" ").toLowerCase().includes(q.toLowerCase());
  }), sort, (d, k) => (k === "max_severity" ? SEV_RANK[d.max_severity] : k === "findings" ? d.findings.length : (d as unknown as Record<string, unknown>)[k]));

  return (
    <Card className="gap-0 py-4">
      <CardContent>
        <Filters>
          <SearchBox value={q} onChange={setQ} placeholder="Filter host, vendor, model…" />
          <NativeSelect value={minSev} onChange={(e) => setMinSev(e.target.value as Severity)} className="w-auto" aria-label="Minimum severity">
            <option value="">Any severity</option><option value="critical">Critical</option><option value="high">High and above</option><option value="medium">Medium and above</option>
          </NativeSelect>
        </Filters>
        <div className="max-h-[62vh] overflow-auto">
          <Table>
            <TableHeader><TableRow>
              <SortHead k="host" sort={sort} onSort={setSort}>Host</SortHead>
              <SortHead k="vendor" sort={sort} onSort={setSort}>Device</SortHead>
              <SortHead k="firmware" sort={sort} onSort={setSort}>Firmware</SortHead>
              <TableHead>Ports</TableHead>
              <TableHead>Media</TableHead>
              <SortHead k="max_severity" sort={sort} onSort={setSort}>Worst</SortHead>
              <SortHead k="findings" sort={sort} onSort={setSort}>Findings</SortHead>
            </TableRow></TableHeader>
            <TableBody>
              {rows.map((d) => {
                const live = (d.streams || []).filter((s) => s.verified).length;
                return (
                  <TableRow key={d.host} {...rowProps(() => onOpen({ kind: "device", device: d }))}>
                    <TableCell className="font-mono text-[12.5px]">{d.host}</TableCell>
                    <TableCell><div className="text-fg-dim">{d.vendor || "Unidentified"}</div>
                      <div className="text-[11.5px] text-faint">{[d.device_type, d.model].filter(Boolean).join(" · ") || "—"}</div></TableCell>
                    <TableCell className="font-mono text-[12px] text-muted-foreground">{d.firmware || "—"}</TableCell>
                    <TableCell className="font-mono text-[12px] text-muted-foreground">{d.open_ports.join(", ")}</TableCell>
                    <TableCell>{live ? <Badge variant="live">{live} live</Badge> : (d.streams?.length ? <Badge variant="outline">{d.streams.length} leads</Badge> : "—")}</TableCell>
                    <TableCell><SeverityBadge severity={d.max_severity} /></TableCell>
                    <TableCell className="font-mono">{d.findings.length}</TableCell>
                  </TableRow>
                );
              })}
              {!rows.length && <TableRow><TableCell colSpan={7} className="py-10 text-center text-muted-foreground">No devices match.</TableCell></TableRow>}
            </TableBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}
