import { useEffect, useMemo, useState } from "react";

export interface EntropicSeedInput {
  seed_id: string;
  hit_edge_ids: number[];
  exec_time_us?: number;
  sanitizer_hits?: number;
  depth?: number;
}

export interface EntropicEnergyCardProps { seeds: EntropicSeedInput[] }

interface ScoreEntry {
  seed_id: string;
  shannon_entropy: number;
  rare_edge_bonus: number;
  energy: number;
  rank: number;
}

interface EntropicReport {
  total_seeds: number;
  mean_entropy: number;
  top_seed_id: string | null;
  scores: ScoreEntry[];
}

export function EntropicEnergyCard({ seeds }: EntropicEnergyCardProps): React.ReactElement {
  const [report, setReport] = useState<EntropicReport>({
    total_seeds: 0,
    mean_entropy: 0,
    top_seed_id: null,
    scores: [],
  });

  useEffect(() => {
    if (seeds.length === 0) return;
    const controller = new AbortController();
    fetch("/api/v1/entropic/score", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ seeds: seeds.slice(0, 64) }),
      signal: controller.signal,
    })
      .then((res) => {
        if (!res.ok) return null;
        return res.json();
      })
      .catch(() => null)
      .then((json) => {
        if (!controller.signal.aborted && json) {
          setReport({
            total_seeds: json.total_seeds ?? 0,
            mean_entropy: json.mean_entropy ?? 0,
            top_seed_id: json.top_seed_id ?? null,
            scores: json.scores ?? [],
          });
        }
      });
    return () => controller.abort();
  }, [seeds]);

  const sorted = useMemo(
    () => [...report.scores].sort((a, b) => a.rank - b.rank).slice(0, 4),
    [report.scores],
  );
  const maxEnergy = useMemo(
    () => Math.max(1, ...sorted.map((s) => s.energy)),
    [sorted],
  );

  return (
    <div className="arena-glass flex w-full flex-col gap-2.5 rounded-[12px] border border-[var(--border-subtle)] px-4 py-3">
      <h3 className="truncate text-xs font-semibold text-[var(--text-primary)]">
        Entropic Rare-Edge Energy
      </h3>
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-mono tabular-nums text-emerald-300">
          Mean H: {report.mean_entropy.toFixed(2)}
        </span>
        <span className="inline-flex items-center rounded-full border border-[var(--border-subtle)] bg-white/[0.06] px-2 py-0.5 text-[10px] font-mono tabular-nums text-[var(--text-secondary)]">
          Top: {report.top_seed_id ?? "none"}
        </span>
      </div>
      {sorted.length === 0 && (
        <p className="truncate text-[10px] text-[var(--text-muted)]">
          No seed profiles collected
        </p>
      )}
      {sorted.length > 0 && (
        <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
          {sorted.map((s) => (
            <div key={s.seed_id} className="flex min-w-0 flex-col gap-1">
              <span className="truncate text-[11px] text-[var(--text-primary)]">
                {s.seed_id}
              </span>
              <span className="font-mono tabular-nums text-[11px] text-emerald-300">
                {s.energy.toFixed(2)}
              </span>
              <div className="h-1 w-full overflow-hidden rounded-[4px] bg-white/[0.06]">
                <div
                  className="h-full rounded-[4px] bg-emerald-500/75"
                  style={{
                    width: `${Math.min(100, Math.max(12, Math.round((s.energy / maxEnergy) * 100)))}%`,
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}