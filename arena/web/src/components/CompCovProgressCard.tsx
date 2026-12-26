import { useEffect, useState } from "react";

export interface CompCovObsInput {
  site_id: number;
  kind: "magic" | "integer" | "string";
  seed_id: string;
  matched_bytes: number[];
  target_bytes: number[];
  base_priority: number;
}

export interface CompCovProgressCardProps {
  observations: CompCovObsInput[];
}

interface CompCovReport {
  total_observations: number;
  max_progress_ratio: number;
  mean_progress_ratio: number;
  scores: Array<{
    site_id: number;
    seed_id: string;
    kind: string;
    prefix_match_len: number;
    total_len: number;
    progress_ratio: number;
    priority_boost: number;
    boosted_priority: number;
  }>;
}

export function CompCovProgressCard({ observations }: CompCovProgressCardProps): React.ReactElement {
  const [report, setReport] = useState<CompCovReport>({
    total_observations: 0,
    max_progress_ratio: 0,
    mean_progress_ratio: 0,
    scores: [],
  });

  useEffect(() => {
    if (observations.length === 0) return;
    const controller = new AbortController();
    fetch("/api/v1/compcov/score", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ observations: observations.slice(0, 32) }),
      signal: controller.signal,
    })
      .then((res) => res.ok && res.json())
      .then((json) => {
        if (!controller.signal.aborted && json && typeof json === "object") {
          setReport(json as CompCovReport);
        }
      })
      .catch(() => {})
      .finally(() => {});
    return () => controller.abort();
  }, [observations]);

  const scoreItems = [...(report.scores || [])].sort((a, b) => b.progress_ratio - a.progress_ratio).slice(0, 4);

  return (
    <div className="arena-glass arena-glass-card-interactive flex w-full flex-col gap-2.5 rounded-[12px] border border-[var(--border-subtle)] px-4 py-3">
      <div className="flex items-center justify-between gap-2.5">
        <h3 className="text-xs font-semibold text-[var(--text-primary)]">CompCov Byte-Progress</h3>
        <div className="flex gap-1.5">
          <span className="border-emerald-500/30 bg-emerald-500/15 text-emerald-300 px-2 py-0.5 text-[10px] font-mono tabular-nums">Max: {Math.round(report.max_progress_ratio * 100)}%</span>
          <span className="border-[var(--border-subtle)] bg-white/[0.06] text-[var(--text-secondary)] px-2 py-0.5 text-[10px] font-mono tabular-nums">Mean: {Math.round(report.mean_progress_ratio * 100)}%</span>
        </div>
      </div>
      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
        {scoreItems.map((s) => (
          <div key={s.site_id} className="flex flex-col gap-1.5">
            <span className="truncate text-xs text-[var(--text-primary)]">{s.seed_id}</span>
            <span className="truncate text-xs font-mono tabular-nums text-[var(--text-secondary)]">
              {s.prefix_match_len}/{s.total_len} B
            </span>
            <div className="flex items-center gap-1.5">
              <span className="text-emerald-400 font-mono tabular-nums text-xs">+{s.priority_boost.toFixed(2)}</span>
              <div className="h-1.5 w-full overflow-hidden rounded-[4px] bg-white/[0.06]">
                <div
                  className="h-full w-full rounded-[4px] bg-emerald-500/75"
                  style={{ width: `${Math.round(s.progress_ratio * 100)}%` }}
                />
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}