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
    <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
      <div
        style={{
          flex: 1,
          height: 8,
          background: "var(--bg-surface)",
          border: "1px solid var(--border-subtle)",
          borderRadius: 4,
          overflow: "hidden",
        }}
      >
        <div
          style={{
            height: "100%",
            width: `${clamped}%`,
            background: "var(--chart-cov)",
            transition: "width 500ms ease",
          }}
        />
      </div>
      <span style={{ fontSize: 12, color: "var(--text-muted)", minWidth: 90, textAlign: "right" }}>
        {label} {clamped.toFixed(0)}%
      </span>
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
    <div
      style={{
        background: "var(--bg-surface)",
        border: "1px solid var(--border-subtle)",
        borderRadius: 12,
        padding: 16,
        display: "flex",
        flexDirection: "column",
        gap: 12,
      }}
    >
      <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600, color: "var(--text-primary)" }}>
        Ensemble Strategy Advisor
      </h3>

      <div style={{ display: "flex", gap: 8 }}>
        <span
          style={{
            fontSize: 12,
            padding: "2px 8px",
            borderRadius: 6,
            border: "1px solid var(--border-subtle)",
            color: "var(--text-secondary)",
          }}
        >
          {phase}
        </span>
        <span
          style={{
            fontSize: 12,
            padding: "2px 8px",
            borderRadius: 6,
            border: "1px solid var(--border-subtle)",
            color: "var(--accent-primary)",
          }}
        >
          {schedule}
        </span>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <WeightBar label="Havoc" pct={wHavoc} />
        <WeightBar label="I2S" pct={wI2S} />
        <WeightBar label="Dict" pct={wDict} />
        <WeightBar label={hasGrammar ? "Grammar" : "Fallback"} pct={wGrammar} />
      </div>

      {plateauSecs > 0 && (
        <div
          style={{
            paddingTop: 8,
            borderTop: "1px solid var(--border-subtle)",
            display: "flex",
            justifyContent: "space-between",
            fontSize: 12,
          }}
        >
          <span style={{ color: "var(--text-muted)" }}>Plateau</span>
          <span
            style={{
              color: wGrammar >= 45 ? "var(--accent-primary)" : "var(--text-secondary)",
              fontWeight: wGrammar >= 45 ? 600 : 400,
            }}
          >
            +{plateauSecs}s
          </span>
        </div>
      )}
    </div>
  );
}
