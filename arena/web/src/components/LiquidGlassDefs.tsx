import type { ReactElement } from "react";

export const GLASS_FILTER_REGULAR = "lg-refract-regular";
export const GLASS_FILTER_HEADER = "lg-refract-header";
export const GLASS_FILTER_LENS = "lg-refract-lens";

const RED = "1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0";
const GREEN = "0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0";
const BLUE = "0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0";
const ADD = { operator: "arithmetic", k1: 0, k2: 1, k3: 1, k4: 0 } as const;

/**
 * Hidden inline SVG holding the three optical liquid-glass filter defs.
 * Pure TypeScript ReactElement , no raw HTML injection, no external URLs.
 */
export function LiquidGlassDefs(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      width="0"
      height="0"
      style={{ position: "absolute", width: 0, height: 0, overflow: "hidden", pointerEvents: "none" }}
      focusable="false"
    >
      <defs>
        {/* Regular: subtle refraction + gentle RGB chromatic dispersion */}
        <filter id={GLASS_FILTER_REGULAR} x="-20%" y="-20%" width="140%" height="140%" colorInterpolationFilters="sRGB">
          <feTurbulence type="fractalNoise" baseFrequency="0.008 0.008" numOctaves="2" seed="7" result="noise" />
          <feGaussianBlur in="noise" stdDeviation="1.2" result="softNoise" />
          <feDisplacementMap in="SourceGraphic" in2="softNoise" scale="6" xChannelSelector="R" yChannelSelector="G" result="disp" />
          <feGaussianBlur in="disp" stdDeviation="0.35" result="sharp" />
          <feColorMatrix in="sharp" type="matrix" values={RED} result="red" />
          <feColorMatrix in="sharp" type="matrix" values={GREEN} result="green" />
          <feColorMatrix in="sharp" type="matrix" values={BLUE} result="blue" />
          <feOffset in="red" dx="0.35" dy="0" result="redOff" />
          <feOffset in="green" dx="0" dy="0" result="greenOff" />
          <feOffset in="blue" dx="-0.35" dy="0" result="blueOff" />
          <feComposite in="redOff" in2="greenOff" {...ADD} result="rg" />
          <feComposite in="rg" in2="blueOff" {...ADD} />
        </filter>

        {/* Header: floating-bar refraction + fine edge dispersion */}
        <filter id={GLASS_FILTER_HEADER} x="-30%" y="-30%" width="160%" height="160%" colorInterpolationFilters="sRGB">
          <feTurbulence type="turbulence" baseFrequency="0.012 0.03" numOctaves="3" seed="11" result="bars" />
          <feGaussianBlur in="bars" stdDeviation="0.8" result="softBars" />
          <feDisplacementMap in="SourceGraphic" in2="softBars" scale="9" xChannelSelector="R" yChannelSelector="G" result="disp" />
          <feColorMatrix in="disp" type="matrix" values={RED} result="red" />
          <feColorMatrix in="disp" type="matrix" values={GREEN} result="green" />
          <feColorMatrix in="disp" type="matrix" values={BLUE} result="blue" />
          <feOffset in="red" dx="0.35" dy="0" result="redOff" />
          <feOffset in="green" dx="0" dy="0" result="greenOff" />
          <feOffset in="blue" dx="-0.35" dy="0" result="blueOff" />
          <feComposite in="redOff" in2="greenOff" {...ADD} result="rg" />
          <feComposite in="rg" in2="blueOff" {...ADD} />
        </filter>

        {/* Lens: crisp compact refraction for recessed segmented pills */}
        <filter id={GLASS_FILTER_LENS} x="-20%" y="-20%" width="140%" height="140%" colorInterpolationFilters="sRGB">
          <feTurbulence type="fractalNoise" baseFrequency="0.02 0.02" numOctaves="2" seed="3" result="noise" />
          <feGaussianBlur in="noise" stdDeviation="0.5" result="softNoise" />
          <feDisplacementMap in="SourceGraphic" in2="softNoise" scale="4" xChannelSelector="R" yChannelSelector="G" result="disp" />
          <feColorMatrix in="disp" type="matrix" values={RED} result="red" />
          <feColorMatrix in="disp" type="matrix" values={GREEN} result="green" />
          <feColorMatrix in="disp" type="matrix" values={BLUE} result="blue" />
          <feOffset in="red" dx="0.35" dy="0" result="redOff" />
          <feOffset in="green" dx="0" dy="0" result="greenOff" />
          <feOffset in="blue" dx="-0.35" dy="0" result="blueOff" />
          <feComposite in="redOff" in2="greenOff" {...ADD} result="rg" />
          <feComposite in="rg" in2="blueOff" {...ADD} />
        </filter>
      </defs>
    </svg>
  );
}