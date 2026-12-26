import React, { useState, useEffect } from "react";

export interface CiGateBadgeProps {
  criticalCrashes: number;
  highCrashes: number;
  lineCoveragePct: number;
  stabilityPct: number;
  plateauSecs?: number;
}

type Verdict = "PASS" | "WARN" | "FAIL";

interface GateData {
  verdict: Verdict;
  passedRules: number;
  totalRules: number;
  summary: string;
}

const VERDICT_CLASSES: Record<Verdict, string> = {
  PASS: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  WARN: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  FAIL: "bg-red-500/15 text-red-300 border-red-500/30",
};

export function CiGateBadge({
  criticalCrashes,
  highCrashes,
  lineCoveragePct,
  stabilityPct,
  plateauSecs = 0,
}: CiGateBadgeProps): React.ReactElement {
  const [data, setData] = useState<GateData | undefined>(undefined);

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
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((raw: unknown) => {
        if (controller.signal.aborted || !raw || typeof raw !== "object") return;
        const json = raw as Record<string, unknown>;
        const passedRules = Number(json.passed_rules ?? json.passedRules ?? 0);
        const totalRules = Number(
          json.total_rules ?? json.totalRules ?? (Array.isArray(json.rules) ? json.rules.length : 0),
        );
        const rawVerdict = String(json.verdict ?? "").toUpperCase();
        const verdict: Verdict = rawVerdict === "FAIL" ? "FAIL" : rawVerdict === "WARN" ? "WARN" : "PASS";
        const summary = String(json.summary ?? "");
        setData({ verdict, passedRules, totalRules, summary });
      })
      .catch(() => undefined);

    return () => controller.abort();
  }, [criticalCrashes, highCrashes, lineCoveragePct, stabilityPct, plateauSecs]);

  const verdict: Verdict =
    data?.verdict ??
    (criticalCrashes >= 1 || highCrashes >= 5 ? "FAIL" : lineCoveragePct < 60 ? "WARN" : "PASS");

  return (
    <div className="arena-glass rounded-[12px] px-4 py-2.5 w-full flex flex-wrap items-center justify-between gap-3 border border-[var(--border-subtle)]">
      <span className="text-sm font-semibold text-[var(--text-primary)]">CI Policy Gate</span>
      <span className={`px-2 py-0.5 rounded-full text-xs border ${VERDICT_CLASSES[verdict]}`}>{verdict}</span>
      <div className="flex items-center gap-3">
        {data && <span className="text-xs text-[var(--text-secondary)]">Rules {data.passedRules}/{data.totalRules}</span>}
        <span className="text-xs text-[var(--text-secondary)]">Cov {lineCoveragePct}%</span>
        <span className="text-xs text-[var(--text-secondary)]">Stability {stabilityPct}%</span>
      </div>
    </div>
  );
}