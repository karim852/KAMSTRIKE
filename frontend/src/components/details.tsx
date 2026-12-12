import { ExternalLink } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Code, ConfidenceBadge, CopyButton, KV, SectionLabel, SeverityBadge } from "@/components/kit";
import type { Device, Exploit, Finding, Stream } from "@/lib/api";

export type Detail =
  | { kind: "finding"; finding: Finding; device?: Device }
  | { kind: "device"; device: Device }
  | { kind: "exploit"; exploit: Exploit }
  | { kind: "stream"; stream: Stream & { host: string } }
  | null;

const nvd = (c: string) => (
  <a key={c} href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}`} target="_blank" rel="noreferrer"
    className="mr-2 inline-flex items-center gap-1 font-mono text-brand hover:underline">{c}<ExternalLink className="size-3" /></a>
);
const Links = ({ urls }: { urls: string[] }) => (
  <ul className="space-y-1 text-sm">
    {urls.map((u) => <li key={u}><a href={u} target="_blank" rel="noreferrer" className="break-all text-brand hover:underline">{u}</a></li>)}
  </ul>
);
const browserPlayable = (p: string) => p === "http-mjpeg" || p === "http-snapshot";

export function DetailSheet({ detail, onClose }: { detail: Detail; onClose: () => void }) {
  return (
    <Sheet open={!!detail} onOpenChange={(o) => !o && onClose()}>
      <SheetContent>
        {detail?.kind === "finding" && <FindingBody f={detail.finding} d={detail.device} />}
        {detail?.kind === "device" && <DeviceBody d={detail.device} />}
        {detail?.kind === "exploit" && <ExploitBody e={detail.exploit} />}
        {detail?.kind === "stream" && <StreamBody s={detail.stream} />}
      </SheetContent>
    </Sheet>
  );
}

function FindingBody({ f, d }: { f: Finding; d?: Device }) {
  return (
    <>
      <SheetHeader>
        <div className="flex items-center gap-2"><SeverityBadge severity={f.severity} /><ConfidenceBadge confidence={f.confidence} /></div>
        <SheetTitle>{f.title.replace(/^\[unverified\]\s*/i, "")}</SheetTitle>
        <SheetDescription className="font-mono">{f.host}{f.port ? `:${f.port}` : ""}</SheetDescription>
      </SheetHeader>
      <div className="px-5 pb-8">
        <KV rows={[
          ["source", <span className="font-mono">{f.source}</span>],
          ["cve", f.cve?.length ? f.cve.map(nvd) : "—"],
          ["device", d ? [d.vendor || "?", d.model, d.firmware].filter(Boolean).join(" ") : "—"],
          ["matched at", <span className="font-mono break-all">{f.matched_at || "—"}</span>],
          ["tags", f.tags?.length ? <span className="flex flex-wrap gap-1">{f.tags.map((t) => <Badge key={t} variant="outline">{t}</Badge>)}</span> : "—"],
        ]} />
        <SectionLabel>Evidence</SectionLabel>
        <Code copy>{f.evidence || "—"}</Code>
        {f.remediation && <><SectionLabel>Remediation</SectionLabel><Code>{f.remediation}</Code></>}
        {Object.keys(f.extra || {}).length > 0 && <><SectionLabel>Detail</SectionLabel><Code>{JSON.stringify(f.extra, null, 2)}</Code></>}
        {f.references?.length > 0 && <><SectionLabel>References</SectionLabel><Links urls={f.references} /></>}
      </div>
    </>
  );
}

function DeviceBody({ d }: { d: Device }) {
  return (
    <>
      <SheetHeader>
        <div className="flex items-center gap-2"><SeverityBadge severity={d.max_severity} />
          {d.device_type && <Badge variant="outline">{d.device_type}</Badge>}</div>
        <SheetTitle className="font-mono">{d.host}</SheetTitle>
        <SheetDescription>{[d.vendor || "Unidentified", d.model].filter(Boolean).join(" · ")}</SheetDescription>
      </SheetHeader>
      <div className="px-5 pb-8">
        <KV rows={[
          ["firmware", <span className="font-mono">{d.firmware || "—"}</span>],
          ["serial", <span className="font-mono">{d.serial || "—"}</span>],
          ["vendor confidence", d.vendor_confidence != null ? `${Math.round(d.vendor_confidence * 100)}%` : "—"],
          ["fingerprint", d.fingerprint_reasons?.length
            ? <span className="flex flex-wrap gap-1">{d.fingerprint_reasons.map((r) => <Badge key={r} variant="outline">{r}</Badge>)}</span> : "—"],
        ]} />
        {d.services?.length > 0 && <>
          <SectionLabel>Services</SectionLabel>
          <ul className="space-y-1 font-mono text-[12.5px] text-fg-dim">
            {d.services.map((s) => <li key={`${s.port}/${s.proto}`}>{s.port}/{s.proto} <span className="text-muted-foreground">{s.name}{s.http_status ? ` · HTTP ${s.http_status}` : ""}{s.http_server ? ` · ${s.http_server}` : ""}{s.http_title ? ` · ${s.http_title}` : ""}</span></li>)}
          </ul></>}
        {d.credentials?.length > 0 && <>
          <SectionLabel>Credentials recovered</SectionLabel>
          <ul className="space-y-1.5">
            {d.credentials.map((c, i) => (
              <li key={i} className="flex items-center gap-2 rounded-md border border-critical/30 bg-critical/5 px-3 py-2 font-mono text-[12.5px]">
                <span className="text-foreground">{c.username}:{c.password || "<empty>"}</span>
                <span className="text-muted-foreground">{c.service}{c.port ? `:${c.port}` : ""}</span>
                {c.note && <Badge variant="outline" className="ml-auto">{c.note}</Badge>}
              </li>))}
          </ul></>}
        {d.streams?.length > 0 && <>
          <SectionLabel>Media endpoints</SectionLabel>
          <ul className="space-y-1.5">
            {d.streams.map((s) => (
              <li key={s.url} className="flex flex-wrap items-center gap-2 font-mono text-[12px] text-fg-dim">
                <span className="break-all">{s.url}</span><Badge variant="outline">{s.protocol}</Badge>
                {s.verified ? <Badge variant="live">verified</Badge> : <Badge variant="outline">lead</Badge>}
              </li>))}
          </ul></>}
        {d.login_surfaces?.length > 0 && <>
          <SectionLabel>Authentication surfaces</SectionLabel>
          <ul className="space-y-1 font-mono text-[12px] text-fg-dim">
            {d.login_surfaces.map((l) => <li key={l.url}>{l.status} {l.scheme} <span className="break-all">{l.url}</span>{l.realm && <span className="text-muted-foreground"> realm {l.realm}</span>}</li>)}
          </ul></>}
        {d.intel?.ip && <>
          <SectionLabel>IP intelligence</SectionLabel>
          <KV rows={[["location", d.intel.location], ["org", d.intel.org], ["asn", d.intel.asn],
            ...Object.entries(d.intel.map_links || {}).map(([k, v]) => [k, <a href={v} target="_blank" rel="noreferrer" className="text-brand hover:underline">open</a>] as [string, React.ReactNode])]} />
        </>}
        {Object.keys(d.osint || {}).length > 0 && <>
          <SectionLabel>Pivot links</SectionLabel>
          <div className="flex flex-wrap gap-2">
            {Object.entries(d.osint).map(([k, v]) => <a key={k} href={v} target="_blank" rel="noreferrer"><Badge variant="secondary" className="hover:text-brand">{k}<ExternalLink /></Badge></a>)}
          </div></>}
        {d.errors?.length > 0 && <><SectionLabel>Errors</SectionLabel><Code>{d.errors.join("\n")}</Code></>}
      </div>
    </>
  );
}

function ExploitBody({ e }: { e: Exploit }) {
  return (
    <>
      <SheetHeader>
        <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={e.severity} />
          {e.wild && <Badge variant="live">in the wild</Badge>}
          {e.intrusive ? <Badge variant="warn">--exploit</Badge> : e.check ? <Badge variant="ok">read-only</Badge> : null}
          {e.advisory && <Badge variant="outline">advisory</Badge>}</div>
        <SheetTitle>{e.title}</SheetTitle>
        <SheetDescription className="font-mono">{e.id}</SheetDescription>
      </SheetHeader>
      <div className="px-5 pb-8">
        <KV rows={[
          ["cve", e.cves.length ? e.cves.map(nvd) : "—"],
          ["vendors", e.vendors.join(", ") + (e.stacks.length ? ` + ${e.stacks.join(", ")}` : "")],
          ["affected", e.affected || "—"],
          ["verification", e.verification],
          ["local check", e.check ? <span><span className="font-mono">{e.check}</span>{e.check_description && <span className="block text-muted-foreground">{e.check_description}</span>}</span> : "—"],
          ["templates", e.templates.length ? <span className="flex flex-wrap gap-1">{e.templates.map((t) => <Badge key={t.id} variant={t.bundled ? "ok" : "outline"}>{t.id}{t.bundled ? "" : " · missing"}</Badge>)}</span> : "—"],
        ]} />
        <SectionLabel>What it is</SectionLabel>
        <p className="text-sm leading-relaxed text-fg-dim">{e.description}</p>
        <SectionLabel>Remediation</SectionLabel>
        <p className="text-sm leading-relaxed text-fg-dim">{e.remediation || "—"}</p>
        <SectionLabel>Run just this entry</SectionLabel>
        <Code copy>{`kamstrike <target> --only ${e.id}${e.intrusive ? " --exploit" : ""}`}</Code>
        {e.references.length > 0 && <><SectionLabel>References</SectionLabel><Links urls={e.references} /></>}
      </div>
    </>
  );
}

function StreamBody({ s }: { s: Stream & { host: string } }) {
  const play = `ffplay -rtsp_transport tcp "${s.url}"`;
  return (
    <>
      <SheetHeader>
        <div className="flex items-center gap-2"><Badge variant="outline">{s.protocol}</Badge>
          {s.verified ? <Badge variant="live">verified</Badge> : <Badge variant="outline">lead</Badge>}</div>
        <SheetTitle className="font-mono">{s.host}</SheetTitle>
        <SheetDescription className="break-all font-mono">{s.url}</SheetDescription>
      </SheetHeader>
      <div className="px-5 pb-8">
        <KV rows={[["state", s.verified ? "verified open" : "unverified lead"],
          ["auth", s.authenticated ? "credentials required" : "none required"], ["note", s.note || "—"]]} />
        <div className="mt-3"><CopyButton value={s.url} label="Copy URL" /></div>
        {browserPlayable(s.protocol)
          ? <div className="mt-4 overflow-hidden rounded-lg border bg-black"><img src={s.url} alt={`Frame from ${s.host}`} className="w-full" /></div>
          : <><SectionLabel>Play it</SectionLabel><Code copy>{play}</Code></>}
        <SectionLabel>Record a 10 second sample</SectionLabel>
        <Code copy>{`ffmpeg -rtsp_transport tcp -i "${s.url}" -t 10 -c copy evidence.mp4`}</Code>
      </div>
    </>
  );
}
