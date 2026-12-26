import { useEffect, useMemo } from "react"

export interface CampaignForecastProps {
  totalExecs: number
  observedEdges: number
  singletons?: number
  doubletons?: number
}

export function CampaignForecastCard({
  totalExecs,
  observedEdges,
  singletons,
  doubletons,
}: CampaignForecastProps): React.ReactElement {
  const saturation = Math.min(100, (observedEdges / totalExecs) * 100)

  const p0 = useMemo(() => {
    const s = singletons ?? 0
    const d = doubletons ?? 0
    return s > 0 && d > 0 ? s * Math.log(1 + d / s) : 0
  }, [singletons, doubletons])

  const estRemaining = totalExecs - observedEdges

  useEffect(() => {
    if (!totalExecs || !observedEdges) return
    const abortController = new AbortController()
    fetch(`/api/v1/campaigns/forecast?execs=${totalExecs}&edges=${observedEdges}`)
      .then(res => res.json())
      .then(data => console.log(data))
      .catch(() => {})
    return () => abortController.abort()
  }, [totalExecs, observedEdges])

  const isSaturated = saturation >= 95

  return (
    <div className="arena-glass rounded-[12px] p-3">
      <h3 className="text-primary font-semibold text-sm">STADS Discovery Forecast (Chao1)</h3>

      <div className="flex items-center gap-4 mt-2">
        <div className="w-full bg-surface border border-subtle rounded-full h-3 overflow-hidden">
          <div
            style={{ width: `${saturation}%` }}
            className="bg-chart-cov h-3 rounded-full transition-all duration-500"
          />
        </div>
      </div>

      <div className="grid grid-cols-2 gap-x-4 gap-y-1 mt-3 text-sm">
        <div className="flex justify-between">
          <span className="text-muted">Observed Edges</span>
          <span className="font-medium tabular-nums">{observedEdges.toLocaleString()}</span>
        </div>
        <div className="flex justify-between">
          <span className="text-muted">Est. Remaining</span>
          <span className="font-medium tabular-nums">{estRemaining.toLocaleString()}</span>
        </div>
        <div className="flex justify-between">
          <span className="text-muted">Good-Turing p0</span>
          <span className="font-semibold tabular-nums zero-minus">{p0.toFixed(4)}</span>
        </div>
      </div>

      <div
        className={`mt-3 text-xs px-2 py-1 rounded-full ${
          isSaturated
            ? "bg-success bg-surface text-success"
            : "bg-muted text-primary border border-subtle"
        }`}
      >
        {isSaturated ? "Saturated (Stop Ready)" : "Exploring"}
      </div>
    </div>
  )
}