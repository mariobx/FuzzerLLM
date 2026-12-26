/**
 * Optic constants for the liquid glass effect (glassMorphism/Glowed).
 * Values are calibrated to Murmur's authentic rust-glass dark obsidian optical tokens,
 * converted to CSS-native units for backdrop-filter and inset box-shadows.
 */

export type GlassMaterialPreset = "regular" | "thick" | "clear" | "lens";

export interface LiquidGlassMaterial {
  refractionPx: number;
  depthPx: number;
  blurPx: number;
  saturationPct: number;
  darkFaceRange: readonly [number, number];
  rimOpacity: number;
  rimBaseOpacity: number;
  darkEdgeOpacity: number;
  innerGlowOpacity: number;
  shadowY: number;
  shadowOpacity: number;
  surfaceAlpha: number;
}

export const LIQUID_GLASS_MATERIALS: Record<GlassMaterialPreset, LiquidGlassMaterial> = {
  regular: {
    refractionPx: 8,
    depthPx: 10,
    blurPx: 18,
    saturationPct: 114,
    darkFaceRange: [0.06, 0.24],
    rimOpacity: 0.42,
    rimBaseOpacity: 0.24,
    darkEdgeOpacity: 0.32,
    innerGlowOpacity: 0.11,
    shadowY: 12,
    shadowOpacity: 0.64,
    surfaceAlpha: 0.74,
  },
  thick: {
    refractionPx: 12,
    depthPx: 14,
    blurPx: 22,
    saturationPct: 118,
    darkFaceRange: [0.08, 0.28],
    rimOpacity: 0.48,
    rimBaseOpacity: 0.28,
    darkEdgeOpacity: 0.34,
    innerGlowOpacity: 0.14,
    shadowY: 14,
    shadowOpacity: 0.72,
    surfaceAlpha: 0.80,
  },
  clear: {
    refractionPx: 14,
    depthPx: 12,
    blurPx: 15,
    saturationPct: 110,
    darkFaceRange: [0.04, 0.18],
    rimOpacity: 0.50,
    rimBaseOpacity: 0.22,
    darkEdgeOpacity: 0.30,
    innerGlowOpacity: 0.09,
    shadowY: 8,
    shadowOpacity: 0.48,
    surfaceAlpha: 0.66,
  },
  lens: {
    refractionPx: 7.5,
    depthPx: 8,
    blurPx: 16,
    saturationPct: 112,
    darkFaceRange: [0.03, 0.14],
    rimOpacity: 0.38,
    rimBaseOpacity: 0.20,
    darkEdgeOpacity: 0.30,
    innerGlowOpacity: 0.10,
    shadowY: 6,
    shadowOpacity: 0.36,
    surfaceAlpha: 0.72,
  },
};

export const DARK_SURFACE_CURVES = {
  canvasBackground: "#000000",
  primaryTextAlpha: 0.96,
  secondaryTextAlpha: 0.64,
  tertiaryTextAlpha: 0.46,
  fillAlpha: 0.11,
  strongFillAlpha: 0.18,
  trackAlpha: 0.083,
};

export const GLASS_FILTER_IDS = {
  regular: "lg-refract-regular",
  header: "lg-refract-header",
  lens: "lg-refract-lens",
} as const;

/**
 * Maps the material to CSS variables for a glass card style.
 */
export function glassSurfaceCssVars(preset: GlassMaterialPreset): Record<string, string> {
  const m = LIQUID_GLASS_MATERIALS[preset];
  return {
    "--lg-blur": `${m.blurPx}px`,
    "--lg-saturate": `${m.saturationPct}%`,
    "--lg-surface-alpha": String(m.surfaceAlpha),
    "--lg-rim-opacity": String(m.rimOpacity),
    "--lg-dark-edge-opacity": String(m.darkEdgeOpacity),
    "--lg-refraction": `${m.refractionPx}px`,
    "--lg-inner-glow": String(m.innerGlowOpacity),
  };
}

/**
 * Calculates the inner border radius for a rounded-lg corner
 * so nested elements with their own radius do not show gaps.
 */
export function squircleRadiusPx(baseRadius: number): number {
  if (baseRadius <= 0) return 0;
  // 1.35 is the continuous-corner factor that makes two inset rounded corners meet.
  const inner = baseRadius - 1.35;
  return Math.max(0, Math.round(inner));
}