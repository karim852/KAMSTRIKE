import { useState, type ReactNode } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown, Check, CircleHelp, Copy, ShieldCheck, ShieldQuestion } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { TableHead } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import type { Severity } from "@/lib/api";

/* ------------------------------------------------------------------ severity */
const SEV_CLASS: Record<Severity, string> = {
  critical: "bg-critical text-white",
  high: "bg-high text-brand-ink",
  medium: "bg-medium text-brand-ink",
  low: "bg-low text-brand-ink",
  info: "bg-info text-white",
};
const SEV_TEXT: Record<Severity, string> = {
  critical: "text-critical", high: "text-high", medium: "text-medium", low: "text-low", info: "text-info",
};
export const sevText = (s: Severity) => SEV_TEXT[s];
export const SEV_VAR: Record<Severity, string> = {
  critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "var(--low)", info: "var(--info)",
};

/** Severity is always spelled out, never colour alone. */
export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span className={cn("inline-flex min-w-[68px] justify-center rounded px-1.5 py-0.5 text-[10.5px] font-bold tracking-wider uppercase", SEV_CLASS[severity], className)}>
      {severity}
    </span>
  );
}

/** Confidence is KamStrike's trust signal: confirmed means the weakness was exercised and proven. */
export function ConfidenceBadge({ confidence }: { confidence: string }) {
  if (confidence === "confirmed")
    return <Badge variant="ok"><ShieldCheck />confirmed</Badge>;
  if (confidence === "likely")
    return <Badge variant="outline"><ShieldQuestion />likely</Badge>;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span><Badge variant="outline" className="border-dashed"><CircleHelp />unverified</Badge></span>
      </TooltipTrigger>
      <TooltipContent>The device looks affected, but KamStrike could not prove it. Verify by hand.</TooltipContent>
    </Tooltip>
  );
}

/* ---------------------------------------------------------------- page chrome */
export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-[22px] font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 max-w-2xl text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function EmptyState({ icon, title, children, action }: { icon?: ReactNode; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed px-6 py-12 text-center">
      {icon && <div className="grid size-11 place-items-center rounded-full bg-panel-2 text-brand [&_svg]:size-5">{icon}</div>}
      <div className="font-medium">{title}</div>
      {children && <div className="max-w-md text-sm text-muted-foreground">{children}</div>}
      {action}
    </div>
  );
}

export function SectionLabel({ children }: { children: ReactNode }) {
  return <h3 className="mt-6 mb-2 text-[11px] font-semibold tracking-[0.09em] text-faint uppercase">{children}</h3>;
}

export function KV({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[120px_1fr] gap-x-4 gap-y-2 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-faint">{k}</dt>
          <dd className="min-w-0 break-words text-fg-dim">{v ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button variant="outline" size="sm" type="button"
      onClick={(e) => {
        e.stopPropagation();
        navigator.clipboard?.writeText(value);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}>
      {done ? <Check className="text-brand" /> : <Copy />}{done ? "Copied" : label}
    </Button>
  );
}

export function Code({ children, copy }: { children: string; copy?: boolean }) {
  return (
    <div className="group relative">
      <pre className="overflow-x-auto rounded-lg border bg-panel-2 p-3 font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-words text-fg-dim">{children}</pre>
      {copy && <div className="absolute top-2 right-2 opacity-0 transition group-hover:opacity-100"><CopyButton value={children} /></div>}
    </div>
  );
}

/* ------------------------------------------------------------------- sorting */
export interface SortState { key: string; dir: 1 | -1 }

export function SortHead({ k, sort, onSort, children, className }: {
  k: string; sort: SortState; onSort: (s: SortState) => void; children: ReactNode; className?: string;
}) {
  const active = sort.key === k;
  return (
    <TableHead className={className} aria-sort={active ? (sort.dir === 1 ? "ascending" : "descending") : "none"}>
      <button type="button" className="inline-flex items-center gap-1 uppercase hover:text-fg-dim"
        onClick={() => onSort({ key: k, dir: active ? (sort.dir === 1 ? -1 : 1) : -1 })}>
        {children}
        {active ? (sort.dir === 1 ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />)
          : <ArrowUpDown className="size-3 opacity-40" />}
      </button>
    </TableHead>
  );
}

export function sortBy<T>(rows: T[], sort: SortState, pick: (row: T, key: string) => unknown): T[] {
  return rows.slice().sort((a, b) => {
    const av = pick(a, sort.key) as string | number, bv = pick(b, sort.key) as string | number;
    if (av === bv) return 0;
    if (av == null) return 1;
    if (bv == null) return -1;
    return (av > bv ? 1 : -1) * sort.dir;
  });
}

/** Clickable table rows that also work from the keyboard. */
export const rowProps = (onOpen: () => void) => ({
  tabIndex: 0,
  role: "button" as const,
  onClick: onOpen,
  onKeyDown: (e: React.KeyboardEvent) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onOpen(); } },
  className: "cursor-pointer focus-visible:bg-panel-2 focus-visible:outline-none",
});
