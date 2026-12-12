import { useMemo, useState } from "react";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { PageHeader, sortBy, SortHead, type SortState } from "@/components/kit";
import { useApi, type Exploit, type Vendor } from "@/lib/api";

/** Coverage per vendor: how deeply KamStrike knows each one. */
export default function Vendors() {
  const vendors = useApi<Vendor[]>("/api/vendors");
  const exploits = useApi<Exploit[]>("/api/exploits");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<SortState>({ key: "entries", dir: -1 });

  const rows = useMemo(() => {
    const ex = exploits.data || [];
    return (vendors.data || []).map((v) => {
      const mine = ex.filter((e) => e.vendors.includes(v.name));
      return { ...v, entriesN: v.entries.length, cves: new Set(mine.flatMap((e) => e.cves)).size, wild: mine.filter((e) => e.wild).length };
    });
  }, [vendors.data, exploits.data]);
  const max = Math.max(1, ...rows.map((r) => r.entriesN));
  const shown = sortBy(rows.filter((r) => !q || [r.name, ...r.aliases, ...r.device_types].join(" ").toLowerCase().includes(q.toLowerCase())),
    sort, (r, k) => (k === "entries" ? r.entriesN : (r as unknown as Record<string, unknown>)[k]));

  return (
    <div>
      <PageHeader title="Vendor coverage" description="Each vendor KamStrike can fingerprint, with how many rules identify it and how many exploits and checks apply to it." />
      <Card className="gap-0 py-4"><CardContent>
        <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter vendor, alias, device type…" className="mb-3 max-w-xs" aria-label="Filter vendors" />
        {vendors.loading ? <Skeleton className="h-96" /> : (
          <Table>
            <TableHeader><TableRow>
              <SortHead k="name" sort={sort} onSort={setSort}>Vendor</SortHead>
              <TableHead>Device types</TableHead>
              <SortHead k="rules" sort={sort} onSort={setSort}>Fingerprint rules</SortHead>
              <SortHead k="entries" sort={sort} onSort={setSort}>Exploits & checks</SortHead>
              <SortHead k="cves" sort={sort} onSort={setSort}>CVEs</SortHead>
              <SortHead k="wild" sort={sort} onSort={setSort}>In the wild</SortHead>
            </TableRow></TableHeader>
            <TableBody>
              {shown.map((v) => (
                <TableRow key={v.name}>
                  <TableCell><div className="font-medium">{v.name}</div>
                    {v.aliases.length > 0 && <div className="max-w-[260px] truncate font-mono text-[11px] text-faint" title={v.aliases.join(", ")}>{v.aliases.join(", ")}</div>}</TableCell>
                  <TableCell><div className="flex flex-wrap gap-1">{v.device_types.map((t) => <Badge key={t} variant="outline">{t}</Badge>)}</div></TableCell>
                  <TableCell className="font-mono">{v.rules}</TableCell>
                  <TableCell className="min-w-[180px]">
                    <Tooltip><TooltipTrigger asChild>
                      <div className="flex items-center gap-2">
                        <div className="h-2 flex-1 rounded-full bg-panel-2"><div className="h-full rounded-full bg-brand" style={{ width: `${(v.entriesN / max) * 100}%` }} /></div>
                        <span className="w-6 text-right font-mono text-sm">{v.entriesN}</span>
                      </div>
                    </TooltipTrigger><TooltipContent className="font-mono">{v.entries.join(", ") || "none"}</TooltipContent></Tooltip>
                  </TableCell>
                  <TableCell className="font-mono">{v.cves || "—"}</TableCell>
                  <TableCell>{v.wild ? <Badge variant="live">{v.wild}</Badge> : <span className="text-faint">—</span>}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent></Card>
    </div>
  );
}
