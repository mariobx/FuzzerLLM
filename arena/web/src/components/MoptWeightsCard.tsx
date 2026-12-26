import React, { useEffect, useState, type ReactElement } from "react";
import { formatPercent } from "../lib/formatters";

export interface MoptOperatorWeight {
  op: string;
  probability: number;
  edgeYield?: number;
}

interface MoptLiveData {
  weights: MoptOperatorWeight[];
  totalUpdates?: number;
}

const DEFAULT_WEIGHTS: MoptOperatorWeight[] = [
  { op: "Bitflip", probability: 1 / 6 },
  { op: "Havoc", probability: 1 / 6 },
  { op: "Splice", probability: 1 / 6 },
  { op: "Dict", probability: 1 / 6 },
  { op: "I2S", probability: 1 / 6 },
  { op: "Grammar", probability: 1 / 6 },
];

async function fetchMopt(
  targetId: string,
  signal: AbortSignal
): Promise<MoptLiveData> {
  const res = await fetch(
    `/api/v1/targets/${encodeURIComponent(targetId)}/mopt`,
    { signal }
  );
  if (!res.ok) {
    throw new Error(`Mopt fetch failed: ${res.status}`);
  }
  return (await res.json()) as MoptLiveData;
}

export function MoptWeightsCard({
  weights: weightsProp,
  i2sHitRatePct,
  targetId,
}: {
  weights?: MoptOperatorWeight[];
  i2sHitRatePct?: number | null;
  targetId?: string | null;
}): ReactElement {
  const [live, setLive] = useState<MoptLiveData | null>(null);
  const [liveError, setLiveError] = useState(false);

  useEffect(() => {
    if (weightsProp) return;

    const id = targetId || "default";
    const controller = new AbortController();

    void fetchMopt(id, controller.signal)
      .then((data) => {
        if (data && data.weights && data.weights.length > 0) {
          setLive(data);
        } else {
          setLiveError(true);
        }
      })
      .catch(() => {
        setLiveError(true);
      });

    return () => {
      controller.abort();
    };
  }, [weightsProp, targetId]);

  const source = weightsProp && weightsProp.length > 0
    ? weightsProp
    : live?.weights
      ? live.weights
      : DEFAULT_WEIGHTS;

  const hasLive = !!live && !liveError;
  const totalUpdates = live?.totalUpdates ?? 0;

  return (
    <div
      className="arena-glass rounded-[12px] p-3"
      style={{
        background: "var(--bg-surface)",
        border: "1px solid var(--border-subtle)",
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div className="flex items-center gap-2">
          <h3
            className="text-sm font-semibold"
            style={{ color: "var(--text-primary)" }}
          >
            MOpt Operator Weights
          </h3>
          {hasLive && (
            <>
              <span
                className="rounded-full px-2 py-0.5 text-xs font-medium"
                style={{
                  background: "var(--chart-cov)",
                  color: "var(--text-primary)",
                }}
              >
                Best: {source.reduce((best, w) =>
                  w.probability > best.probability ? w : best
                ).op}
              </span>
              <span
                className="rounded-full px-2 py-0.5 text-xs"
                style={{ color: "var(--text-muted)" }}
              >
                Updates: {totalUpdates}
              </span>
            </>
          )}
        </div>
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
            <th className="text-left pb-1 pr-3 whitespace-nowrap font-medium">Operator</th>
            <th className="text-left pb-1 pr-3 whitespace-nowrap font-medium">Probability</th>
            <th className="text-left pb-1 pr-3 whitespace-nowrap font-medium w-full">Distribution</th>
            <th className="text-right pb-1 whitespace-nowrap font-medium">Edge Yield</th>
          </tr>
        </thead>
        <tbody>
          {source.map((w) => {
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