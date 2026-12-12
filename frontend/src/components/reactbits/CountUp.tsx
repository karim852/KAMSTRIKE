import { useEffect, useRef } from "react";
import { useInView } from "motion/react";

/**
 * Count Up, adapted from React Bits (reactbits.dev, Text Animations).
 * Counts from the last shown value to `to` once the number is in view, with an ease-out
 * curve. The final value is always written, even if animation frames never run (a
 * background tab, reduced motion, a headless browser), so a number is never left at 0.
 */
export default function CountUp({
  to, from = 0, duration = 1.4, decimals = 0, suffix = "", className = "",
}: { to: number; from?: number; duration?: number; decimals?: number; suffix?: string; className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const shown = useRef(from);
  const inView = useInView(ref, { once: true });
  const fmt = (n: number) =>
    new Intl.NumberFormat("en-US", { minimumFractionDigits: decimals, maximumFractionDigits: decimals }).format(n) + suffix;

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (!inView || reduce || shown.current === to) {
      if (inView || reduce) shown.current = to;
      el.textContent = fmt(shown.current);
      return;
    }
    const start = shown.current, t0 = performance.now(), ms = duration * 1000;
    let raf = 0;
    const tick = (now: number) => {
      const p = Math.min(1, (now - t0) / ms);
      const v = start + (to - start) * (1 - Math.pow(1 - p, 4));
      el.textContent = fmt(v);
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    const settle = window.setTimeout(() => { el.textContent = fmt(to); }, ms + 250);
    shown.current = to;
    return () => { cancelAnimationFrame(raf); window.clearTimeout(settle); el.textContent = fmt(to); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [inView, to, duration, decimals, suffix]);

  return <span ref={ref} className={`tabular-nums ${className}`}>{fmt(from)}</span>;
}
