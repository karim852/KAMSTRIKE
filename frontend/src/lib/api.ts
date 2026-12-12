// Types and fetchers for the stdlib JSON API in kamstrike/web/server.py.
import { useCallback, useEffect, useRef, useState } from "react";

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEV_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export interface Meta {
  version: string;
  profiles: Record<string, number>;
  severities: Severity[];
  templates: { count: number; library: string };
  screenshots: { available: boolean; reason: string };
  counts: { vendors: number; kb_entries: number; cves: number; credentials: number };
}

export interface Finding {
  host: string; title: string; severity: Severity; confidence: "possible" | "likely" | "confirmed";
  source: string; cve: string[]; port: number | null; vendor: string; evidence: string;
  remediation: string; references: string[]; matched_at: string; tags: string[];
  extra: Record<string, unknown>;
}
export interface Stream {
  url: string; protocol: string; authenticated: boolean; verified: boolean; note: string;
}
export interface Device {
  host: string; vendor: string; vendor_confidence: number; model: string; firmware: string;
  serial: string; device_type: string; fingerprint_reasons: string[]; open_ports: number[];
  services: { port: number; proto: string; name: string; http_status: number | null; http_server: string; http_title: string }[];
  credentials: { username: string; password: string; service: string; port: number | null; note: string }[];
  streams: Stream[];
  login_surfaces: { url: string; status: number; scheme: string; realm: string; title: string }[];
  screenshots: { file: string; title?: string; url?: string }[];
  intel: { ip?: string; location?: string; org?: string; asn?: string; country?: string; map_links?: Record<string, string> };
  osint: Record<string, string>;
  findings: Finding[];
  errors: string[];
  max_severity: Severity;
}
export interface ScanStats {
  hosts_scanned?: number; hosts_responding?: number; devices_identified?: number;
  findings_total?: number; findings_confirmed?: number; by_severity?: Partial<Record<Severity, number>>;
  credentials_found?: number; streams_found?: number; stream_leads?: number;
  login_surfaces?: number; screenshots?: number;
}
export interface RunMeta {
  operator?: string; label?: string; targets?: string[]; target_count?: number;
  started_at_iso?: string; launched_from?: string;
}
export interface ScanSummary {
  id: string; state: "running" | "complete" | "failed"; started_at?: number; finished_at?: number;
  duration_sec?: number; run?: RunMeta; targets?: string[]; stats: ScanStats;
  progress?: ProgressEvent | null; error?: string;
}
export interface Report {
  run: RunMeta; started_at: number; finished_at: number; duration_sec: number;
  stats: ScanStats; devices: Device[];
}
export interface ProgressEvent { stage: string; at: number; [k: string]: unknown }
export interface ScanStatus {
  id: string; state: string; progress: ProgressEvent[]; error?: string; targets?: string[];
}
export interface Exploit {
  id: string; title: string; severity: Severity; description: string; cves: string[];
  vendors: string[]; stacks: string[]; device_types: string[]; check: string;
  check_description: string; templates: { id: string; bundled: boolean }[];
  intrusive: boolean; advisory: boolean; wild: boolean; affected: string;
  remediation: string; references: string[]; verification: string;
}
export interface Vendor {
  name: string; device_types: string[]; aliases: string[]; rules: number; entries: string[];
}
export interface Named { name: string; count: number }
export interface Overview {
  scans: number;
  totals: Required<Omit<ScanStats, "by_severity">>;
  by_severity: Record<Severity, number>;
  rates: { identification: number | null; evidence: number | null };
  speed: { median_scan_sec: number | null; median_sec_per_host: number | null; fastest_scan_sec: number | null };
  vendors: Named[]; device_types: Named[]; sources: Named[]; top_cves: Named[];
  history: { id: string; label: string; started_at: number; findings: number; critical: number; high: number; hosts: number; duration_sec: number }[];
}

export class ApiError extends Error {}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  const text = await res.text();
  let data: unknown;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text.slice(0, 400) }; }
  if (!res.ok) throw new ApiError((data as { error?: string }).error || res.statusText);
  return data as T;
}

/** Fetch on mount (and on `deps` change); optional polling that pauses while the tab is hidden. */
export function useApi<T>(path: string | null, opts: { pollMs?: number } = {}) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(!!path);
  const alive = useRef(true);

  const load = useCallback(async () => {
    if (!path) return;
    try {
      const d = await api<T>(path);
      if (alive.current) { setData(d); setError(null); }
    } catch (e) {
      if (alive.current) setError((e as Error).message);
    } finally {
      if (alive.current) setLoading(false);
    }
  }, [path]);

  useEffect(() => {
    alive.current = true;
    setLoading(!!path);
    load();
    let id: number | undefined;
    const start = () => { if (opts.pollMs && !id) id = window.setInterval(load, opts.pollMs); };
    const stop = () => { if (id) { window.clearInterval(id); id = undefined; } };
    const onVis = () => (document.hidden ? stop() : (load(), start()));
    start();
    document.addEventListener("visibilitychange", onVis);
    return () => { alive.current = false; stop(); document.removeEventListener("visibilitychange", onVis); };
  }, [load, opts.pollMs]);

  return { data, error, loading, reload: load };
}
