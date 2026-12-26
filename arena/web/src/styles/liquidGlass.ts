/**
 * Optic constants for the liquid glass effect (glassMorphism/Glowed).
 * Values are the dark-mode portfolio from MasterKPG/rust-glass,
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
    refractionPx: 17,
    depthPx: 13,
    blurPx: 26,
    saturationPct: 175,
    darkFaceRange: [0.114, 0.585],
    rimOpacity: 0.42,
    rimBaseOpacity: 0.34,
    darkEdgeOpacity: 0.74,
    innerGlowOpacity: 0.22,
    shadowY: 12,
    shadowOpacity: 0.58,
    surfaceAlpha: 0.44,
  },
  thick: {
    refractionPx: 20,
    depthPx: 16,
    blurPx: 34,
    saturationPct: 185,
    darkFaceRange: [0.128, 0.601],
    rimOpacity: 0.46,
    rimBaseOpacity: 0.36,
    darkEdgeOpacity: 0.78,
    innerGlowOpacity: 0.26,
    shadowY: 12,
    shadowOpacity: 0.68,
    surfaceAlpha: 0.64,
  },
  clear: {
    refractionPx: 24,
    depthPx: 18,
    blurPx: 18,
    saturationPct: 160,
    darkFaceRange: [0.258, 0.683],
    rimOpacity: 0.58,
    rimBaseOpacity: 0.39,
    darkEdgeOpacity: 0.72,
    innerGlowOpacity: 0.18,
    shadowY: 8,
    shadowOpacity: 0.42,
    surfaceAlpha: 0.30,
  },
  lens: {
    refractionPx: 14,
    depthPx: 10,
    blurPx: 14,
    saturationPct: 190,
    darkFaceRange: [0.024, 0.403],
    rimOpacity: 0.36,
    rimBaseOpacity: 0.28,
    darkEdgeOpacity: 0.70,
    innerGlowOpacity: 0.14,
    shadowY: 6,
    shadowOpacity: 0.24,
    surfaceAlpha: 0.52,
  },
};

export const DARK_SURFACE_CURVES = {
  canvasBackground: "#040406",
  primaryTextAlpha: 0.96,
  secondaryTextAlpha: 0.66,
  tertiaryTextAlpha: 0.42,
  fillAlpha: 0.11,
  strongFillAlpha: 0.18,
  trackAlpha: 0.083,
};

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