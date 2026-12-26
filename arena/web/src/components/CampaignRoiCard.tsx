import React, { useEffect, useState } from "react";

export interface CampaignRoiCardProps {
  coresUsed: number;
  elapsedSecs: number;
  totalExecs: number;
  covEdges: number;
  uniqueCrashes: number;
}

export function CampaignRoiCard({
  coresUsed,
  elapsedSecs,
  totalExecs,
  covEdges,
  uniqueCrashes,
}: CampaignRoiCardProps): React.ReactElement {
  const [grade, setGrade] = useState<"A" | "B" | "C">("B");
  const [efficiency, setEfficiency] = useState<number>(0);
  const [estimatedCost, setEstimatedCost] = useState<string>("$0.00");

  useEffect(() => {
    const controller = new AbortController();

    fetch("/api/v1/campaigns/roi", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cores_used: coresUsed, elapsed_secs: elapsedSecs, total_execs: totalExecs, cov_edges: covEdges, unique_crashes: uniqueCrashes }),
      signal: controller.signal,
    })
      .then(res => {
        if (!res.ok) throw new Error("Fetch failed");
        return res.json();
      })
      .catch(() => {
        throw new Error("Request error");
      })
      .then(data => {
        if (controller.signal.aborted) throw new Error("Aborted");
        setGrade(data.grade as "A" | "B" | "C");
        setEfficiency(data.efficiency_score || 0);
        setEstimatedCost(`$${Number(data.estimated_cost_usd ?? 0).toFixed(2)}`);
      })
      .catch(() => {
        setGrade("B");
        setEfficiency(Math.round((covEdges / Math.max(1, coresUsed * elapsedSecs)) * 100));
        setEstimatedCost("$0.00");
      });

    return () => controller.abort();
  }, [coresUsed, elapsedSecs, totalExecs, covEdges, uniqueCrashes]);

  const coresHours = Math.max(1, coresUsed) * (elapsedSecs / 3600);
  const edgesPerCoreHour = coresHours > 0 ? covEdges / coresHours : 0;
  const coreHrsDisplay = coresHours.toFixed(2);

  const gradeStyles: Record<"A" | "B" | "C", string> = {
    A: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    B: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    C: "bg-red-500/15 text-red-300 border-red-500/30",
  };

  return (
    <div className="arena-glass rounded-[12px] px-4 py-3 w-full flex flex-wrap items-center justify-between gap-3 border border-[var(--border-subtle)]">
      <div>
        <h3 className="text-sm font-medium text-[var(--text-primary)]">Campaign ROI Scorecard</h3>
        <span className={`inline-flex items-center px-2 py-1 rounded-full text-xs font-medium border ${gradeStyles[grade]}`}>
          Grade {grade}
        </span>
      </div>
      <div className="flex gap-4 text-sm text-[var(--text-secondary)]">
        <span className="font-medium">Core-Hrs: {coreHrsDisplay}</span>
        <span className="font-medium">Edges/Core-Hr: {edgesPerCoreHour.toFixed(0)}</span>
        <span className="font-medium">Est. Cost: {estimatedCost}</span>
        <span className="font-medium">Efficiency: {efficiency}/100</span>
      </div>
    </div>
  );
}