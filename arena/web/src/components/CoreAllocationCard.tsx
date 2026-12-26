import React, { useState, useEffect } from "react";

export interface CoreSchedTargetInput {
  target_id: string;
  cov_velocity_per_min: number;
  unique_crashes: number;
  plateau_secs: number;
  rss_mb: number;
  rss_ceiling_mb?: number;
}

export interface CoreAllocationCardProps {
  targets: CoreSchedTargetInput[];
  totalCores: number;
}

export function CoreAllocationCard({ targets, totalCores }: CoreAllocationCardProps): React.ReactElement {
  const [allocation, setAllocation] = useState<
    Array<{ target_id: string; cores_assigned: number; share_pct: number; starvation_guard_active: boolean; rationale: string }>
  >([]);

  useEffect(() => {
    if (targets.length > 0 && totalCores > 0) {
      const payload = { targets: targets.slice(0, 16), total_cores: totalCores, min_cores_per_target: 1 };
      fetch("/api/v1/scheduler/allocate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      })
        .then((res) => res.json())
        .then((data) => setAllocation(data))
        .catch(() => setAllocation([]));
    }
  }, [targets, totalCores]);

  return (
    <div className="arena-glass rounded-[12px] px-4 py-3 w-full flex flex-col gap-2.5 border border-[var(--border-subtle)]">
      <div className="flex items-center justify-between mb-0.5">
        <h3 className="text-base font-medium">{`Adaptive Core Allocation`}</h3>
        <span className="bg-emerald-500/15 text-emerald-300 border-emerald-500/30 rounded-full px-2 py-0.5 text-xs">
          {`${totalCores} cores across ${targets.length} targets`}
        </span>
      </div>

      <div className="flex items-center gap-2.5 overflow-x-auto">
        {allocation.slice(0, 6).map((t) => (
          <div key={t.target_id} className="flex flex-col gap-1 min-w-[140px]">
            <span className="text-sm text-gray-300">{t.target_id}</span>
            <div className="bg-white/[0.06] h-1.5 rounded-full w-full overflow-hidden relative">
              <div
                className={`h-1.5 rounded-full bg-[var(--accent-primary)]/75 absolute top-0`}
                style={{ width: `${Math.min(100, t.share_pct)}%`, left: 0 }}
              />
            </div>
            <span className="text-xs text-gray-400">{`${t.cores_assigned}c (${Math.round(t.share_pct)}%)`}</span>
            {t.starvation_guard_active && (
              <span className="text-xs bg-emerald-500/10 text-emerald-300 border-emerald-500/30 rounded px-1.5 py-0.5">Floor</span>
            )}
          </div>
        ))}
      </div>

      {allocation.length === 0 && (
        <p className="text-xs text-gray-500">Allocation preview while loading...</p>
      )}
    </div>
  );
}