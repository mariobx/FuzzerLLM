import type { ReactElement } from "react";

/**
 * LiquidGlassBackdrop
 *
 * Fixed, GPU composited backdrop for the Arena v2 dark smoked glass theme.
 * Provides two soft radial depth pools plus three wide Bezier ribbon paths
 * and a fine grain filter so frosted panels (WorkspaceRail, TopHeader,
 * GlassCard, modals) refract real dark depth through backdrop-filter.
 *
 * All color comes from semantic CSS custom properties defined in the theme
 * stylesheet. No hardcoded hex values, no external assets, no interaction.
 */
export function LiquidGlassBackdrop(): ReactElement {
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none"
    >
      {/* Soft radial ambient depth pools */}
      <div
        className="absolute inset-0"
        style={{
          background:
            "radial-gradient(52rem 36rem at 12% 8%, var(--backdrop-glow-primary) 0%, transparent 70%)," +
            " radial-gradient(60rem 44rem at 88% 92%, var(--backdrop-glow-secondary) 0%, transparent 72%)",
        }}
      />

      {/* Sweeping smoked glass ribbons with specular edges */}
      <svg
        viewBox="0 0 1440 900"
        preserveAspectRatio="xMidYMid slice"
        className="h-full w-full"
        role="presentation"
        focusable="false"
      >
        <defs>
          <filter
            id="arena-glass-grain"
            x="-5%"
            y="-5%"
            width="110%"
            height="110%"
          >
            <feTurbulence
              type="fractalNoise"
              baseFrequency="0.9"
              numOctaves="2"
              stitchTiles="stitch"
              result="noise"
            />
            <feColorMatrix
              in="noise"
              type="matrix"
              values="0 0 0 0 1  0 0 0 0 1  0 0 0 0 1  0 0 0 0.025 0"
            />
            <feComposite operator="over" in2="SourceGraphic" />
          </filter>
        </defs>

        <g filter="url(#arena-glass-grain)">
          {/* Primary wide ribbon sweeping behind the top bar and left rail */}
          <path
            d="M -120 210 C 320 120, 720 320, 1560 190 L 1560 340 C 740 470, 300 270, -120 370 Z"
            fill="var(--backdrop-ribbon-a)"
          />
          <path
            d="M -120 226 C 320 136, 720 336, 1560 206"
            fill="none"
            stroke="var(--backdrop-ribbon-specular)"
            strokeWidth="1.5"
            strokeOpacity="0.5"
          />

          {/* Secondary ribbon crossing the workspace card region */}
          <path
            d="M -120 560 C 420 430, 860 660, 1560 520 L 1560 680 C 880 820, 400 590, -120 720 Z"
            fill="var(--backdrop-ribbon-b)"
          />
          <path
            d="M -120 576 C 420 446, 860 676, 1560 536"
            fill="none"
            stroke="var(--backdrop-ribbon-specular)"
            strokeWidth="1.5"
            strokeOpacity="0.35"
          />

          {/* Low tertiary ribbon anchoring the bottom edge */}
          <path
            d="M -120 800 C 380 730, 980 880, 1560 770 L 1560 920 L -120 920 Z"
            fill="var(--backdrop-ribbon-a)"
            fillOpacity="0.65"
          />
          <path
            d="M -120 808 C 380 738, 980 888, 1560 778"
            fill="none"
            stroke="var(--backdrop-ribbon-specular)"
            strokeWidth="1"
            strokeOpacity="0.25"
          />
        </g>
      </svg>
    </div>
  );
}