import React, { useState, useEffect } from "react";

export interface CiGateBadgeProps {
  criticalCrashes: number;
  highCrashes: number;
  lineCoveragePct: number;
  stabilityPct: number;
  plateauSecs?: number;
}

export function CiGateBadge({
  criticalCrashes,
  highCrashes,
  lineCoveragePct,
  stabilityPct,
  plateauSecs = 0,
}: CiGateBadgeProps): React.ReactElement {
  const [data, setData] = useState<
    | { verdict: "PASS" | "WARN" | "FAIL"; passedRules: number; totalRules: number; summary: string }
    | undefined
  >(undefined);

  useEffect(() => {
    const controller = new AbortController();

    fetch("/api/v1/campaigns/ci-gate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        metrics: {
          critical_crashes: criticalCrashes,
          high_crashes: highCrashes,
          line_coverage_pct: lineCoveragePct,
          stability_pct: stabilityPct,
          plateau_secs: plateauSecs,
          cov_regression_pct: 0,
        },
      }),
      signal: controller.signal,
    }).then((res) => res.json()).catch(() => {});

    return () => controller.abort();
  }, [criticalCrashes, highCrashes, lineCoveragePct, stabilityPct, plateauSecs]);

  const criticalThreshold = 1;
  const highThreshold = 5;
  const coverageMin = 60;
  const isFail = criticalCrashes >= criticalThreshold || highCrashes >= highThreshold;
  const isWarn = !isFail && lineCoveragePct < coverageMin;

  const verdict: "PASS" | "WARN" | "FAIL" = data?.verdict ?? (isFail ? "FAIL" : isWarn ? "WARN" : "PASS");
  const bg = {
    PASS: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    WARN: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    FAIL: "bg-red-500/15 text-red-300 border-red-500/30",
  }[verdict];

  return (
    <div className="arena-glass rounded-[12px] px-4 py-2.5 w-full flex flex-wrap items-center justify-between gap-3 border border-[var(--border-subtle)]">
      <span className="text-sm font-semibold">CI Policy Gate</span>
      <span className={`px-2 py-0.5 rounded-full text-xs ${bg}`}>{verdict}</span>
      <div className="flex items-center gap-3">
        {data && (
          <>
            <span className="text-xs text-[var(--text-secondary)]">{data.passedRules}/{data.totalRules} rules</span>
            <span className="text-xs text-[var(--text-secondary)] truncate max-w-[250px]">{data.summary}</span>
          </>
        )}
      </div>
    </div>
  );
}