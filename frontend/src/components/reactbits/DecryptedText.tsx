import { useEffect, useState } from "react";

const GLYPHS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#%&@$<>/\\";

/**
 * Decrypted Text, adapted from React Bits (reactbits.dev, Text Animations).
 * Reveals the text left to right out of scrambled glyphs on mount. Screen readers get the
 * real text immediately; the animation is decorative and skipped under reduced motion.
 */
export default function DecryptedText({
  text, speed = 38, className = "", scrambleClassName = "text-brand/80",
}: { text: string; speed?: number; className?: string; scrambleClassName?: string }) {
  const [revealed, setRevealed] = useState(0);
  const [, setTick] = useState(0);

  useEffect(() => {
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      setRevealed(text.length);
      return;
    }
    setRevealed(0);
    const id = window.setInterval(() => {
      setRevealed((r) => {
        if (r >= text.length) { window.clearInterval(id); return r; }
        return r + 1;
      });
      setTick((t) => t + 1);
    }, speed);
    return () => window.clearInterval(id);
  }, [text, speed]);

  return (
    <span className={className}>
      <span className="sr-only">{text}</span>
      <span aria-hidden="true">
        {text.split("").map((ch, i) =>
          i < revealed || ch === " " ? (
            <span key={i}>{ch}</span>
          ) : (
            <span key={i} className={scrambleClassName}>
              {GLYPHS[Math.floor(Math.random() * GLYPHS.length)]}
            </span>
          ),
        )}
      </span>
    </span>
  );
}
