import type { ReactElement } from "react";

/**
 * LiquidGlassBackdrop
 *
 * Fixed, GPU composited backdrop for the Arena v2 rust-glass obsidian theme.
 * Pure var(--bg-canvas) canvas keeps gutters pitch-black; a restrained silver sheen and
 * hairline horizon sit behind the top bar, and faint crimson/slate optical ribs
 * live strictly inside the workspace region. Fine SVG grain prevents banding.
 *
 * All color comes from semantic CSS custom properties. No external assets,
 * no raw HTML injection, no interaction.
 */
export function LiquidGlassBackdrop(): ReactElement {
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none"
      style={{ backgroundColor: "var(--bg-canvas)" }}
    >
      {/* Restrained top-bar silver-white sheen */}
      <div
        className="absolute inset-x-0 top-0 h-[18vh]"
        style={{
          background:
            "radial-gradient(64% 18% at 50% 0%, rgba(255, 255, 255, 0.075) 0%, rgba(255, 255, 255, 0.02) 48%, transparent 100%)",
        }}
      />

      {/* Ultra-fine 1px top horizon hairline */}
      <div
        className="absolute inset-x-0 top-0 h-px"
        style={{
          background:
            "linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.09), transparent)",
        }}
      />

      {/* Interior crimson/slate optical light ribs, inset from outer frame */}
      <div
        className="absolute inset-x-[8%] inset-y-[10%] rounded-[2rem]"
        style={{
          background:
            "radial-gradient(38rem 20rem at 18% 22%, var(--backdrop-ribbon-a) 0%, transparent 72%)," +
            " radial-gradient(44rem 24rem at 82% 78%, var(--backdrop-ribbon-b) 0%, transparent 74%)",
          opacity: 0.07,
        }}
      />

      {/* Specular rib hairline crossing the workspace */}
      <div
        className="absolute inset-x-[12%] top-[26%] h-px"
        style={{
          background:
            "linear-gradient(90deg, transparent, var(--backdrop-ribbon-specular), transparent)",
          opacity: 0.06,
        }}
      />

      {/* Fine SVG grain so dark gradients never band */}
      <svg
        viewBox="0 0 1440 900"
        preserveAspectRatio="none"
        className="absolute inset-0 h-full w-full"
        role="presentation"
        focusable="false"
      >
        <defs>
          <filter id="arena-obsidian-grain" x="0" y="0" width="100%" height="100%">
            <feTurbulence
              type="fractalNoise"
              baseFrequency="0.85"
              numOctaves="2"
              stitchTiles="stitch"
              result="noise"
            />
            <feColorMatrix
              in="noise"
              type="matrix"
              values="0 0 0 0 1  0 0 0 0 1  0 0 0 0 1  0 0 0 0.018 0"
            />
          </filter>
        </defs>
        <rect width="1440" height="900" filter="url(#arena-obsidian-grain)" />
      </svg>
    </div>
  );
}