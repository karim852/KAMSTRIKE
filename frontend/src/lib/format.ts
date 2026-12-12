export const nf = new Intl.NumberFormat("en-US");

export function pct(r: number | null | undefined, digits = 0): string {
  return r == null ? "—" : `${(r * 100).toFixed(digits)}%`;
}

export function duration(sec: number | null | undefined): string {
  if (sec == null) return "—";
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 60) return `${sec.toFixed(sec < 10 ? 1 : 0)} s`;
  const m = Math.floor(sec / 60), s = Math.round(sec % 60);
  if (m < 60) return `${m}m ${s.toString().padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${(m % 60).toString().padStart(2, "0")}m`;
}

const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
export function ago(epochSec: number | null | undefined): string {
  if (!epochSec) return "—";
  const diff = epochSec - Date.now() / 1000;
  const abs = Math.abs(diff);
  if (abs < 60) return rtf.format(Math.round(diff), "second");
  if (abs < 3600) return rtf.format(Math.round(diff / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), "hour");
  return rtf.format(Math.round(diff / 86400), "day");
}

export function localTime(epochSec: number | null | undefined): string {
  if (!epochSec) return "—";
  return new Date(epochSec * 1000).toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

export function shortDate(epochSec: number): string {
  return new Date(epochSec * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
