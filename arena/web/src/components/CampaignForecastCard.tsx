import { useEffect, useMemo, useState } from "react"

export interface CampaignForecastProps {
  totalExecs: number
  observedEdges: number
  singletons?: number
  doubletons?: number
}

interface ForecastApiResponse {
  chao1_total?: number
  f0_hat?: number
  saturation_pct?: number
  recommended_stop?: boolean
}

export function CampaignForecastCard({
  totalExecs,
  observedEdges,
  singletons,
  doubletons,
}: CampaignForecastProps): React.ReactElement {
  const [remote, setRemote] = useState<ForecastApiResponse | null>(null)

  const local = useMemo(() => {
    const f1 = singletons ?? (observedEdges > 0 ? Math.max(1, Math.round(observedEdges * 0.08)) : 0)
    const f2 = doubletons ?? (observedEdges > 0 ? Math.max(1, Math.round(observedEdges * 0.14)) : 0)
    const f0Hat = f2 > 0 ? (f1 * f1) / (2 * f2) : (f1 * Math.max(0, f1 - 1)) / 2
    const chao1Total = observedEdges + f0Hat
    const satPct =
      chao1Total > 0 ? Math.min(100, Math.max(0, (observedEdges / chao1Total) * 100)) : 0
    const p0 = totalExecs > 0 ? Math.min(1, f1 / totalExecs) : 1
    return { f1, f2, f0Hat, chao1Total, satPct, p0 }
  }, [totalExecs, observedEdges, singletons, doubletons])

  useEffect(() => {
    if (observedEdges <= 0) {
      setRemote(null)
      return
    }
    const controller = new AbortController()
    fetch("/api/v1/campaigns/forecast", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        total_execs: totalExecs,
        total_edges_seen: observedEdges,
        f1_singletons: local.f1,
        f2_doubletons: local.f2,
      }),
      signal: controller.signal,
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: ForecastApiResponse | null) => {
        if (data) setRemote(data)
      })
      .catch(() => {})
    return () => controller.abort()
  }, [totalExecs, observedEdges, local.f1, local.f2])

  const f0Hat = remote?.f0_hat ?? local.f0Hat
  const satPct = remote?.saturation_pct ?? local.satPct
  const recommendedStop = remote?.recommended_stop ?? false
  const estRemaining = Math.max(0, Math.round(f0Hat))
  const saturated = recommendedStop || satPct >= 90

  return (
    <div className="arena-glass rounded-[12px] p-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-primary font-semibold text-sm">
          STADS Discovery Forecast (Chao1)
        </h3>
        <span
          className="text-xs px-2 py-0.5 rounded-full border"
          style={{
            borderColor: "var(--border-subtle)",
            color: saturated ? "var(--accent-primary)" : "var(--text-secondary)",
          }}
        >
          {saturated ? "Saturated" : "Exploring"}
        </span>
      </div>

      <div className="mt-3">
        <div className="rounded-full overflow-hidden" style={{ background: "var(--border-subtle)", height: 8 }}>
          <div
            style={{
              width: `${satPct.toFixed(1)}%`,
              height: "100%",
              background: "var(--chart-cov)",
            }}
          />
        </div>
        <div className="mt-1 text-right text-xs" style={{ color: "var(--text-secondary)" }}>
          {satPct.toFixed(1)}%
        </div>
      </div>

      <div className="grid grid-cols-3 gap-x-3 mt-3 text-xs">
        <div>
          <div className="text-muted">Observed</div>
          <div className="font-semibold" style={{ fontVariantNumeric: "tabular-nums", color: "var(--text-primary)" }}>
            {observedEdges.toLocaleString()}
          </div>
        </div>
        <div>
          <div className="text-muted">Est. Remaining</div>
          <div className="font-semibold" style={{ fontVariantNumeric: "tabular-nums", color: "var(--text-primary)" }}>
            {estRemaining.toLocaleString()}
          </div>
        </div>
        <div>
          <div className="text-muted">Good-Turing p0</div>
          <div className="font-semibold" style={{ fontVariantNumeric: "tabular-nums", color: "var(--accent-primary)" }}>
            {local.p0.toFixed(4)}
          </div>
        </div>
      </div>
    </div>
  )
}