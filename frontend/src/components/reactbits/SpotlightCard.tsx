import { useRef, type ReactNode, type MouseEvent } from "react";
import { cn } from "@/lib/utils";

/**
 * Spotlight Card, adapted from React Bits (reactbits.dev, Components).
 * A radial glow follows the cursor. Pure CSS variables, no animation loop.
 */
export default function SpotlightCard({
  children, className, spotlight = "rgba(11, 245, 174, 0.10)",
}: { children: ReactNode; className?: string; spotlight?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const onMove = (e: MouseEvent<HTMLDivElement>) => {
    const el = ref.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty("--mx", `${e.clientX - rect.left}px`);
    el.style.setProperty("--my", `${e.clientY - rect.top}px`);
  };
  return (
    <div ref={ref} onMouseMove={onMove}
      className={cn("group relative overflow-hidden rounded-xl border bg-card", className)}
      style={{ ["--spot" as string]: spotlight }}>
      <div aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-0 transition-opacity duration-300 group-hover:opacity-100"
        style={{ background: "radial-gradient(420px circle at var(--mx, 50%) var(--my, 0%), var(--spot), transparent 60%)" }} />
      <div className="relative">{children}</div>
    </div>
  );
}
