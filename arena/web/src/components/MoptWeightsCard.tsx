import React, { type ReactElement } from "react";
import { formatPercent } from "../lib/formatters";

export interface MoptOperatorWeight {
  op: string;
  probability: number;
  edgeYield?: number;
}

const DEFAULT_WEIGHTS: MoptOperatorWeight[] = [
  { op: "Bitflip", probability: 1 / 6 },
  { op: "Havoc", probability: 1 / 6 },
  { op: "Splice", probability: 1 / 6 },
  { op: "Dict", probability: 1 / 6 },
  { op: "I2S", probability: 1 / 6 },
  { op: "Grammar", probability: 1 / 6 },
];

export function MoptWeightsCard({
  weights,
  i2sHitRatePct,
}: {
  weights?: MoptOperatorWeight[];
  i2sHitRatePct?: number | null;
}): ReactElement {
  const effective =
    weights && weights.length > 0 ? weights : DEFAULT_WEIGHTS;

  return (
    <div
      className="arena-glass rounded-[12px] p-3"
      style={{
        background: "var(--bg-surface)",
        border: "1px solid var(--border-subtle)",
      }}
    >
      <div className="flex items-center justify-between mb-3">
        <h3
          className="text-sm font-semibold"
          style={{ color: "var(--text-primary)" }}
        >
          MOpt Operator Weights
        </h3>
        {i2sHitRatePct != null && (
          <span
            className="rounded-full px-2 py-0.5 text-xs font-medium"
            style={{
              background: "var(--chart-cov)",
              color: "var(--text-primary)",
            }}
          >
            I2S Hit Rate: {formatPercent(i2sHitRatePct)}
          </span>
        )}
      </div>

      <table className="w-full text-xs">
        <thead>
          <tr style={{ color: "var(--text-muted)" }}>
            <th className="text-left pb-1 font-medium">Operator</th>
            <th className="text-left pb-1 font-medium">Probability</th>
            <th className="text-left pb-1 font-medium w-full">Bar</th>
            <th className="text-right pb-1 font-medium">Edge Yield</th>
          </tr>
        </thead>
        <tbody>
          {effective.map((w) => {
            const barWidth = Math.min(100, Math.max(0, w.probability * 100));
            return (
              <tr key={w.op} style={{ color: "var(--text-secondary)" }}>
                <td
                  className="py-1 pr-2 whitespace-nowrap font-mono"
                  style={{ color: "var(--text-primary)" }}
                >
                  {w.op}
                </td>
                <td
                  className="py-1 pr-2 whitespace-nowrap"
                  style={{ fontVariantNumeric: "tabular-nums" }}
                >
                  {formatPercent(w.probability * 100)}
                </td>
                <td className="py-1 pr-2">
                  <div
                    className="rounded-[4px] overflow-hidden"
                    style={{
                      background: "var(--border-subtle)",
                      height: 8,
                    }}
                  >
                    <div
                      className="rounded-[4px]"
                      style={{
                        width: `${barWidth}%`,
                        height: "100%",
                        background: "var(--accent-primary)",
                      }}
                    />
                  </div>
                </td>
                <td
                  className="py-1 text-right whitespace-nowrap"
                  style={{
                    fontVariantNumeric: "tabular-nums",
                    color: "var(--text-muted)",
                  }}
                >
                  {w.edgeYield != null ? formatPercent(w.edgeYield) : "-"}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default MoptWeightsCard;