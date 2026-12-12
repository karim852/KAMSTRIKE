import { createContext, useContext } from "react";
import type { Meta, ScanSummary } from "./api";

export interface AppCtx {
  meta: Meta | null;
  scans: ScanSummary[];
  reloadScans: () => void;
  openNewScan: () => void;
}
export const Ctx = createContext<AppCtx>({ meta: null, scans: [], reloadScans: () => {}, openNewScan: () => {} });
export const useApp = () => useContext(Ctx);
