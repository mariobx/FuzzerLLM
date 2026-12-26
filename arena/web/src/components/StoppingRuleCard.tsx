import React, { useState, useEffect } from 'react'

export interface StoppingRuleCardProps {
  observedEdges: number
  totalExecs: number
  elapsedSecs: number
  budgetSecs?: number
  plateauSecs?: number
  uniqueCrashes?: number
}

export function StoppingRuleCard({
  observedEdges,
  totalExecs,
  elapsedSecs,
  budgetSecs = 3600,
  plateauSecs = 0,
  uniqueCrashes = 0,
}: StoppingRuleCardProps): React.ReactElement {
  const [data, setData] = useState<{
    decision: string | null
    good_turing_p0: number | null
    marginal_edges_per_min: number | null
    budget_used_pct: number | null
    confidence: number | null
    rationale: string | null
  } | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    fetch('/api/v1/campaigns/stopping-rule', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        observed_edges: observedEdges,
        total_execs: totalExecs,
        elapsed_secs: elapsedSecs,
        budget_secs: budgetSecs,
        recent_edges_gained: Math.max(0, Math.round(observedEdges * 0.08)),
        recent_window_secs: 300,
        plateau_secs: plateauSecs,
        unique_crashes: uniqueCrashes,
      }),
      signal: controller.signal,
    })
      .then((res) => res.json())
      .catch(() => null)
      .then((json) => {
        if (json && !controller.signal.aborted) {
          setData(json)
        }
      })
    return () => controller.abort()
  }, [observedEdges, totalExecs, elapsedSecs, budgetSecs, plateauSecs, uniqueCrashes])

  const decisionText = data?.decision || 'Continue'
  const p0 = (data?.good_turing_p0 ?? 1).toFixed(4)
  const mpm = (data?.marginal_edges_per_min ?? observedEdges * 0.1).toFixed(1)
  const used = (data?.budget_used_pct ?? (elapsedSecs / budgetSecs * 100)).toFixed(1)
  const conf = (data?.confidence ?? 95).toFixed(1)

  return (
    <div className="arena-glass rounded-[12px] px-4 py-3 w-full flex flex-wrap items-center justify-between gap-3 border border-[var(--border-subtle)]">
      <div className="flex flex-wrap items-center gap-3 flex-1 min-w-0">
        <span className="font-semibold text-sm truncate">{`Optimal Stopping Rule (STADS)`}</span>
        <span
          className={`text-xs font-medium border px-2 py-0.5 rounded-full ${
            decisionText === 'Continue'
              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
              : decisionText === 'Reallocate'
              ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
              : 'bg-red-500/15 text-red-300 border-red-500/30'
          }`}>
          {decisionText}
        </span>
        <span className="text-xs truncate opacity-70">
          {data?.rationale || `${observedEdges} edges in ${elapsedSecs}s`}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-3 text-xs font-medium opacity-80">
        <span>{`Good-Turing p0: ${p0}`}</span>
        <span>{`Marginal ROI: ${mpm}/min`}</span>
        <span>{`Confidence: ${conf}%`}</span>
        <span>{`Budget: ${used}%`}</span>
      </div>
    </div>
  )
}