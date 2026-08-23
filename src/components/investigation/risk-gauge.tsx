"use client";

import { useEffect, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { RISK_CATEGORY_COLOR, RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { cn } from "@/lib/utils";
import { RiskCategory } from "@/types/investigation";

/**
 * The product's headline number: a radial threat gauge that sweeps to the
 * real risk score once, on mount, with the value counting up alongside it.
 *
 * The arc is a stroked circle whose `stroke-dashoffset` is animated by CSS
 * (a compositor-friendly property) rather than by re-rendering React on
 * every frame — only the counted-up digits re-render, and they do so off a
 * single rAF loop that stops as soon as it reaches the score.
 *
 * Colour comes from `RISK_CATEGORY_COLOR`, the same severity ramp the rest
 * of the app uses. Red is reachable only from `Critical`.
 *
 * Under `prefers-reduced-motion` the gauge renders at its final value with
 * no sweep and no count-up.
 */
export function RiskGauge({
  score,
  category,
  size = 168,
  className,
}: {
  score: number;
  category: RiskCategory;
  size?: number;
  className?: string;
}) {
  const reduceMotion = useReducedMotion();
  const display = RISK_CATEGORY_DISPLAY[category];
  const color = RISK_CATEGORY_COLOR[category];

  // An unassessed investigation has no score to show. The detectors did
  // produce a number, but with no evidence behind it there is nothing for it
  // to be a score *of* — rendering it, and sweeping the arc to match, would
  // present a confident-looking measurement of nothing.
  const unassessed = category === RiskCategory.Unassessed;
  const clamped = unassessed ? 0 : Math.max(0, Math.min(100, score));
  const stroke = Math.round(size * 0.055);
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  // A 270° arc (three quarters), rotated so the gap sits at the bottom.
  const arcFraction = 0.75;
  const arcLength = circumference * arcFraction;
  const progress = arcLength * (clamped / 100);

  const [animated, setAnimated] = useState(0);
  const [released, setReleased] = useState(false);
  const frame = useRef<number | undefined>(undefined);

  // Derived, not stored: with reduced motion the gauge simply *is* at its
  // final value, so there is no state to synchronize and no effect to run.
  const shown = reduceMotion ? clamped : animated;
  const swept = reduceMotion ? true : released;

  useEffect(() => {
    if (reduceMotion) return;
    // Let the first paint land at 0 so the CSS transition has something to
    // animate from, then release both the arc and the counter together.
    const start = performance.now();
    const durationMs = 900;
    const raf = requestAnimationFrame(() => setReleased(true));

    function tick(now: number) {
      const t = Math.min(1, (now - start) / durationMs);
      // Matches the arc's easing so the digits and the sweep stay in step.
      const eased = 1 - Math.pow(1 - t, 3);
      setAnimated(clamped * eased);
      if (t < 1) frame.current = requestAnimationFrame(tick);
    }
    frame.current = requestAnimationFrame(tick);

    return () => {
      cancelAnimationFrame(raf);
      if (frame.current !== undefined) cancelAnimationFrame(frame.current);
    };
  }, [clamped, reduceMotion]);

  return (
    <div
      className={cn("relative shrink-0", className)}
      style={{ width: size, height: size }}
      role="meter"
      aria-valuenow={Math.round(clamped)}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={unassessed ? "Not assessed: no risk score available" : `Risk score ${Math.round(clamped)} out of 100, ${display.label}`}
    >
      {/* The 270° arc is rotated *inside* the SVG rather than with a CSS
          transform on the element: a CSS rotation grows the element's
          layout bounding box (a 168px square becomes ~238px wide), which
          pushed the page into horizontal overflow at 1024–1280px. An SVG
          transform leaves the layout box exactly `size` square. */}
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <g transform={`rotate(-225 ${size / 2} ${size / 2})`}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--border-strong)"
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={`${arcLength} ${circumference}`}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={`${arcLength} ${circumference}`}
          strokeDashoffset={swept ? arcLength - progress : arcLength}
          style={{
            transition: reduceMotion ? undefined : "stroke-dashoffset 900ms cubic-bezier(0.22,1,0.36,1)",
            filter: `drop-shadow(0 0 ${stroke}px color-mix(in oklch, ${color} 45%, transparent))`,
          }}
        />
        </g>
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span
          className="text-numeric text-[2.75rem] leading-none font-semibold"
          style={{ color }}
          aria-hidden={unassessed}
        >
          {unassessed ? "—" : Math.round(shown)}
        </span>
        <span className="text-metadata mt-1.5 !tracking-[0.18em]" style={{ color }}>
          {display.shortLabel}
        </span>
        <span className="text-metadata mt-1 opacity-60">
          {unassessed ? "No evidence" : "Risk score"}
        </span>
      </div>
    </div>
  );
}
