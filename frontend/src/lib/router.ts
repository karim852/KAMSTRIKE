import { useEffect, useState } from "react";

export type View = "overview" | "scans" | "map" | "live" | "exploits" | "vendors";
export const VIEWS: View[] = ["overview", "scans", "map", "live", "exploits", "vendors"];

export interface Route { view: View; scanId?: string }

function parse(): Route {
  const [, view, id] = window.location.hash.replace(/^#/, "").split("/");
  return { view: (VIEWS as string[]).includes(view) ? (view as View) : "overview", scanId: id ? decodeURIComponent(id) : undefined };
}

export function navigate(view: View, scanId?: string) {
  window.location.hash = `/${view}${scanId ? "/" + encodeURIComponent(scanId) : ""}`;
}

export function useRoute(): Route {
  const [route, setRoute] = useState(parse);
  useEffect(() => {
    const on = () => setRoute(parse());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}
