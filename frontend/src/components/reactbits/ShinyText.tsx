import { cn } from "@/lib/utils";

/**
 * Shiny Text, adapted from React Bits (reactbits.dev, Text Animations).
 * A light band sweeps across the text. CSS only.
 */
export default function ShinyText({ text, className }: { text: string; className?: string }) {
  return (
    <span
      className={cn("inline-block bg-clip-text text-transparent animate-[shine_4s_linear_infinite]", className)}
      style={{
        backgroundImage:
          "linear-gradient(110deg, var(--fg-dim) 35%, var(--accent-brand) 50%, var(--fg-dim) 65%)",
        backgroundSize: "220% 100%",
      }}>
      {text}
    </span>
  );
}
