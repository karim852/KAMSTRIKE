import { useEffect, useMemo, useState } from "react";
import { Camera, ExternalLink, Info, RefreshCw, Video } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input, NativeSelect } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { DetailSheet, type Detail } from "@/components/details";
import { CopyButton, EmptyState, PageHeader, SectionLabel } from "@/components/kit";
import { useApp } from "@/lib/context";
import { useLatestReport } from "@/lib/useLatestReport";
import type { Stream } from "@/lib/api";

const playable = (p: string) => p === "http-mjpeg" || p === "http-snapshot";

export default function Live() {
  const { scans } = useApp();
  const done = scans.filter((s) => s.state === "complete");
  const [scanId, setScanId] = useState<string | undefined>();
  const { id, data } = useLatestReport(scanId);
  const [q, setQ] = useState("");
  const [verifiedOnly, setVerifiedOnly] = useState(false);
  const [auto, setAuto] = useState(false);
  const [bust, setBust] = useState(Date.now());
  const [detail, setDetail] = useState<Detail>(null);

  useEffect(() => {
    if (!auto) return;
    const t = window.setInterval(() => !document.hidden && setBust(Date.now()), 5000);
    return () => window.clearInterval(t);
  }, [auto]);

  const streams = useMemo(() => (data?.devices || []).flatMap((d) =>
    (d.streams || []).map((s) => ({ ...s, host: d.host, vendor: d.vendor })))
    .filter((s) => (!verifiedOnly || s.verified) && (!q || [s.host, s.vendor, s.url, s.protocol].join(" ").toLowerCase().includes(q.toLowerCase()))),
    [data, q, verifiedOnly]);
  const shots = (data?.devices || []).flatMap((d) => (d.screenshots || []).map((s) => ({ ...s, host: d.host, vendor: d.vendor })));
  const enc = id ? encodeURIComponent(id) : "";

  return (
    <div>
      <PageHeader title="Live & screenshots"
        description="Media endpoints and login-page screenshots from one scan. Frames are pulled by your browser straight from the device, so this only works from a host that can reach it."
        actions={done.length > 1 && (
          <NativeSelect value={id} onChange={(e) => setScanId(e.target.value)} aria-label="Scan" className="w-auto">
            {done.map((s) => <option key={s.id} value={s.id}>{s.run?.label || s.id}</option>)}
          </NativeSelect>
        )} />

      <div className="mb-4 flex flex-wrap items-center gap-4">
        <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter host, vendor…" className="max-w-xs" aria-label="Filter streams" />
        <Label className="cursor-pointer"><Checkbox checked={verifiedOnly} onCheckedChange={(v) => setVerifiedOnly(!!v)} />Verified only</Label>
        <Label className="cursor-pointer"><Checkbox checked={auto} onCheckedChange={(v) => setAuto(!!v)} />Refresh snapshots every 5 s</Label>
        <Button variant="outline" size="sm" onClick={() => setBust(Date.now())}><RefreshCw />Refresh frames</Button>
      </div>

      {streams.length === 0 ? (
        <EmptyState icon={<Video />} title="No media endpoints in this scan">Keep the media discovery stage on when you launch a scan.</EmptyState>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
          {streams.map((s) => <StreamTile key={s.url} s={s} bust={bust} onOpen={() => setDetail({ kind: "stream", stream: s })} />)}
        </div>
      )}

      <SectionLabel>Screenshots</SectionLabel>
      {shots.length === 0 ? (
        <EmptyState icon={<Camera />} title="No screenshots in this scan">Turn on the screenshots stage when you launch a scan.</EmptyState>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
          {shots.map((s) => {
            const src = `/api/scans/${enc}/screenshots/${encodeURIComponent(s.file)}`;
            return (
              <a key={s.file} href={src} target="_blank" rel="noreferrer" className="group overflow-hidden rounded-xl border bg-card transition hover:border-brand-dim">
                <div className="aspect-video bg-black"><img loading="lazy" src={src} alt={`Screenshot of ${s.host}`} className="size-full object-contain transition group-hover:scale-[1.02]" /></div>
                <div className="flex items-center gap-2 border-t px-3 py-2 text-[12px]">
                  <span className="font-mono text-fg-dim">{s.host}</span><Badge variant="outline">{s.vendor || "?"}</Badge>
                  <span className="ml-auto truncate text-faint">{(s.title || "").slice(0, 32)}</span>
                </div>
              </a>
            );
          })}
        </div>
      )}
      <DetailSheet detail={detail} onClose={() => setDetail(null)} />
    </div>
  );
}

function StreamTile({ s, bust, onOpen }: { s: Stream & { host: string; vendor: string }; bust: number; onOpen: () => void }) {
  const [failed, setFailed] = useState(false);
  const src = `${s.url}${s.url.includes("?") ? "&" : "?"}_=${bust}`;
  return (
    <div className="overflow-hidden rounded-xl border bg-card">
      <button type="button" onClick={onOpen} className="relative grid aspect-video w-full place-items-center bg-black text-center" aria-label={`Open ${s.host} ${s.protocol}`}>
        {playable(s.protocol) && !failed
          ? <img src={src} alt="" className="size-full object-contain" onError={() => setFailed(true)} />
          : <span className="px-4 font-mono text-[11.5px] text-faint">
              {failed ? "Frame unavailable from this browser" : <>{s.protocol.toUpperCase()} cannot play in a browser<br /><span className="inline-flex items-center gap-1 text-muted-foreground"><Info className="size-3" />Open for a player command</span></>}
            </span>}
        {s.verified && <span className="absolute top-2 left-2 inline-flex items-center gap-1.5 rounded bg-black/70 px-1.5 py-0.5 text-[10.5px] font-bold tracking-wider text-record"><span className="size-1.5 animate-pulse rounded-full bg-record" />LIVE</span>}
      </button>
      <div className="flex items-center gap-2 border-t px-3 py-2 text-[12px]">
        <span className="font-mono text-fg-dim">{s.host}</span>
        <Badge variant="outline">{s.protocol}</Badge>
        <span className="ml-auto flex gap-1">
          <CopyButton value={s.url} label="URL" />
          <Button asChild variant="ghost" size="sm"><a href={s.url} target="_blank" rel="noreferrer" aria-label="Open stream URL"><ExternalLink /></a></Button>
        </span>
      </div>
    </div>
  );
}
