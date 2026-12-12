import { useApp } from "./context";
import { useApi, type Report } from "./api";

/** The newest finished scan's report, for pages that show one scan at a time. */
export function useLatestReport(scanId?: string) {
  const { scans } = useApp();
  const id = scanId || scans.find((s) => s.state === "complete")?.id;
  const res = useApi<Report>(id ? `/api/scans/${encodeURIComponent(id)}` : null);
  return { id, ...res };
}
