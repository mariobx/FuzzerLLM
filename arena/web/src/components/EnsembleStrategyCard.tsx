import React from "react";

export interface EnsembleStrategyCardProps {
  elapsedSecs: number;
  plateauSecs?: number;
  hasGrammar?: boolean;
  hasDirectedTargets?: boolean;
}

const BOOTSTRAP_END = 30;
const EXPLORATION_END = 90;
const DIRECTED_END = 120;

type Phase = "Bootstrap" | "Exploration" | "Directed" | "Saturation";
type Schedule = "FAST" | "EXPLORE" | "DIRECTED" | "COE";

interface Weights {
  havoc: number;
  i2s: number;
  dict: number;
  grammar: number;
}

function resolvePhase(
  elapsedSecs: number,
  hasGrammar: boolean,
  hasDirectedTargets: boolean,
): Phase {
  if (elapsedSecs < BOOTSTRAP_END) return "Bootstrap";
  if (elapsedSecs < EXPLORATION_END) return "Exploration";
  if (hasGrammar || hasDirectedTargets || elapsedSecs >= DIRECTED_END) {
    return "Saturation";
  }
  return "Directed";
}

function resolveSchedule(phase: Phase): Schedule {
  switch (phase) {
    case "Bootstrap":
      return "FAST";
    case "Exploration":
      return "EXPLORE";
    case "Directed":
      return "DIRECTED";
    default:
      return "COE";
  }
}

function resolveWeights(
  phase: Phase,
  hasGrammar: boolean,
  hasDirectedTargets: boolean,
): Weights {
  if (phase === "Bootstrap") {
    return { havoc: 0.25, i2s: 0.35, dict: 0.15, grammar: 0.25 };
  }
  if (phase === "Exploration") {
    return { havoc: 0.3, i2s: 0.4, dict: 0.15, grammar: 0.15 };
  }
  if (phase === "Directed") {
    if (hasGrammar && hasDirectedTargets) {
      return { havoc: 0.2, i2s: 0.1, dict: 0.6, grammar: 0.1 };
    }
    if (hasGrammar) {
      return { havoc: 0.1, i2s: 0.1, dict: 0.3, grammar: 0.5 };
    }
    return { havoc: 0.1, i2s: 0.2, dict: 0.2, grammar: 0.5 };
  }
  return { havoc: 0.1, i2s: 0.15, dict: 0.2, grammar: 0.55 };
}

interface BarProps {
  label: string;
  pct: number;
}

function WeightBar({ label, pct }: BarProps): React.ReactElement {
  const clamped = Math.max(0, Math.min(100, pct));
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-[11px] font-medium text-[var(--text-primary)]">{label}</span>
        <span className="font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
          {clamped.toFixed(0)}%
        </span>
      </div>
      <div className="h-2 overflow-hidden rounded-full bg-white/[0.06]">
        <div
          className="h-full rounded-full bg-emerald-500/75 transition-[width] duration-500 ease-out"
          style={{ width: `${clamped}%` }}
        />
      </div>
    </div>
  );
}

export function EnsembleStrategyCard({
  elapsedSecs,
  plateauSecs = 0,
  hasGrammar = true,
  hasDirectedTargets = false,
}: EnsembleStrategyCardProps): React.ReactElement {
  const phase = resolvePhase(elapsedSecs, hasGrammar, hasDirectedTargets);
  const schedule = resolveSchedule(phase);
  const weights = resolveWeights(phase, hasGrammar, hasDirectedTargets);

  const wHavoc = weights.havoc * 100;
  const wI2S = weights.i2s * 100;
  const wDict = weights.dict * 100;
  const wGrammar = weights.grammar * 100;

  return (
    <div className="arena-glass flex w-full flex-col gap-3 rounded-[12px] border border-[var(--border-subtle)] px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold text-[var(--text-primary)]">
          Ensemble Strategy Advisor
        </h3>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="rounded-md border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
            {phase}
          </span>
          <span className="rounded-md border border-[var(--border-subtle)] bg-white/[0.06] px-2 py-0.5 text-[11px] font-medium text-[var(--accent-primary)]">
            {schedule}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
        <WeightBar label="Havoc" pct={wHavoc} />
        <WeightBar label="I2S" pct={wI2S} />
        <WeightBar label="Dict" pct={wDict} />
        <WeightBar label={hasGrammar ? "Grammar" : "Fallback"} pct={wGrammar} />
      </div>

      {plateauSecs > 0 && (
        <div className="flex items-center justify-between border-t border-[var(--border-subtle)] pt-2 text-[11px]">
          <span className="text-[var(--text-secondary)]">Plateau</span>
          <span
            className={
              wGrammar >= 45
                ? "font-mono font-semibold tabular-nums text-[var(--accent-primary)]"
                : "font-mono tabular-nums text-[var(--text-secondary)]"
            }
          >
            +{plateauSecs}s
          </span>
        </div>
      )}
    </div>
  );
}