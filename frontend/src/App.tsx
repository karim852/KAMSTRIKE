import { lazy, Suspense, useMemo, useState } from "react";
import { Bug, Building2, ExternalLink, Globe2, LayoutDashboard, Plus, Radar, Video } from "lucide-react";
import { Skeleton } from "@/components/ui/skeleton";
import { MotionConfig } from "motion/react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { useApi, type Meta, type ScanSummary } from "@/lib/api";
import { Ctx } from "@/lib/context";
import { navigate, useRoute, type View } from "@/lib/router";
import Overview from "@/pages/Overview";
import Scans from "@/pages/Scans";
import Live from "@/pages/Live";
import Exploits from "@/pages/Exploits";
import Vendors from "@/pages/Vendors";
import NewScan from "@/pages/NewScan";

// the map carries the world geometry, so it loads only when opened
const WorldMap = lazy(() => import("@/pages/WorldMap"));

const NAV: { view: View; label: string; icon: typeof Radar }[] = [
  { view: "overview", label: "Overview", icon: LayoutDashboard },
  { view: "scans", label: "Scans", icon: Radar },
  { view: "map", label: "World map", icon: Globe2 },
  { view: "live", label: "Live & shots", icon: Video },
  { view: "exploits", label: "Exploits", icon: Bug },
  { view: "vendors", label: "Vendors", icon: Building2 },
];

export default function App() {
  const route = useRoute();
  const meta = useApi<Meta>("/api/meta");
  const scans = useApi<ScanSummary[]>("/api/scans", { pollMs: 15000 });
  const [newOpen, setNewOpen] = useState(false);
  const running = (scans.data || []).filter((s) => s.state === "running").length;

  const ctx = useMemo(() => ({
    meta: meta.data, scans: scans.data || [], reloadScans: scans.reload, openNewScan: () => setNewOpen(true),
  }), [meta.data, scans.data, scans.reload]);

  return (
    <Ctx.Provider value={ctx}>
      <MotionConfig reducedMotion="user">
      <TooltipProvider>
        <div className="flex min-h-screen">
          {/* ---------------------------------------------------------- sidebar */}
          <aside className="sticky top-0 hidden h-screen w-[232px] shrink-0 flex-col border-r bg-panel/60 px-3 py-4 md:flex">
            <a href="#/overview" className="mb-6 flex items-center gap-2.5 px-2" aria-label="KAMSTRIKE overview">
              <img src="/icon.svg" alt="" className="h-7 w-auto" />
              <img src="/wordmark.svg" alt="KAMSTRIKE" className="h-[13px] w-auto" />
            </a>
            <Button className="mb-5 w-full" onClick={() => setNewOpen(true)}><Plus />New scan</Button>
            <nav className="flex flex-col gap-0.5" aria-label="Main">
              {NAV.map(({ view, label, icon: Icon }) => {
                const active = route.view === view;
                return (
                  <a key={view} href={`#/${view}`} aria-current={active ? "page" : undefined}
                    className={cn(
                      "group relative flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13.5px] font-medium transition-colors",
                      active ? "bg-panel-2 text-foreground" : "text-muted-foreground hover:bg-panel-2/60 hover:text-foreground",
                    )}>
                    {active && <span className="absolute top-1.5 bottom-1.5 left-0 w-[2px] rounded-full bg-brand" />}
                    <Icon className={cn("size-4", active ? "text-brand" : "")} />
                    {label}
                    {view === "scans" && running > 0 && (
                      <Badge variant="warn" className="ml-auto"><span className="size-1.5 animate-pulse rounded-full bg-medium" />{running}</Badge>
                    )}
                  </a>
                );
              })}
            </nav>
            <div className="mt-auto space-y-3 px-2 text-[11.5px] text-faint">
              {meta.data && (
                <div className="rounded-lg border bg-panel-2/60 p-3 leading-relaxed">
                  <div className="mb-1 flex items-center gap-1.5 text-fg-dim">
                    <span className="size-1.5 rounded-full bg-brand shadow-[0_0_8px_var(--accent-brand)]" />
                    Engine ready · v{meta.data.version}
                  </div>
                  Runs offline. No API key, no CDN.
                </div>
              )}
              <a href="/classic" className="flex items-center gap-1 hover:text-fg-dim">Classic dashboard <ExternalLink className="size-3" /></a>
            </div>
          </aside>

          {/* ------------------------------------------------------------- main */}
          <div className="flex min-w-0 flex-1 flex-col">
            <header className="sticky top-0 z-30 flex items-center gap-3 border-b bg-background/80 px-4 py-2.5 backdrop-blur md:hidden">
              <img src="/icon.svg" alt="" className="h-6" />
              <select aria-label="View" value={route.view} onChange={(e) => navigate(e.target.value as View)}
                className="rounded-md border bg-panel-2 px-2 py-1 text-sm">
                {NAV.map((n) => <option key={n.view} value={n.view}>{n.label}</option>)}
              </select>
              <Button size="sm" className="ml-auto" onClick={() => setNewOpen(true)}><Plus />Scan</Button>
            </header>
            <main className="mx-auto w-full max-w-[1480px] flex-1 px-4 py-6 md:px-8 md:py-8">
              {route.view === "overview" && <Overview />}
              {route.view === "scans" && <Scans scanId={route.scanId} />}
              {route.view === "map" && (
                <Suspense fallback={<Skeleton className="h-[520px] rounded-xl" />}><WorldMap /></Suspense>
              )}
              {route.view === "live" && <Live />}
              {route.view === "exploits" && <Exploits />}
              {route.view === "vendors" && <Vendors />}
            </main>
          </div>
        </div>
        <NewScan open={newOpen} onOpenChange={setNewOpen} />
      </TooltipProvider>
      </MotionConfig>
    </Ctx.Provider>
  );
}
