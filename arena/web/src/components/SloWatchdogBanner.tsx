import React from 'react'

export interface SloWatchdogBannerProps {
  execsPerSec: number
  stabilityPct: number
  rssMb: number
  plateauSecs?: number
}

export function SloWatchdogBanner({
  execsPerSec,
  stabilityPct,
  rssMb,
  plateauSecs = 0
}: SloWatchdogBannerProps): React.ReactElement {
  const isHealthy =
    stabilityPct >= 85 && rssMb <= 4096 && plateauSecs <= 600

  const statusText = isHealthy ? 'Healthy' : 'SLO Alert'
  const bgClass = isHealthy
    ? 'bg-success/10 text-success border-success/20'
    : 'bg-warning/10 text-warning border-warning/20'
  
  const actionHint = isHealthy
    ? undefined
    : stabilityPct < 70 ? 'Audit harness determinism'
      : rssMb > 2560 ? 'Throttle workers'
      : undefined

  return (
    <div className="arena-glass rounded-[12px] p-3 w-full max-w-xl border bg-white">
      <div className="flex items-center justify-between mb-2">
        <h4 className="font-semibold text-sm text-text-primary">Campaign SLO Watchdog</h4>
        <span className={`inline-block px-2 py-0.5 rounded-full text-xs font-medium ${bgClass}`}>
          {statusText}
        </span>
      </div>

      <div className="flex items-center space-x-6">
        <div>
          <div className="text-[10px] uppercase text-text-muted tracking-tight">Throughput</div>
          <div className="text-lg font-medium fontVariantNumeric: tabular-nums">{execsPerSec} exec/s</div>
        </div>

        <div>
          <div className="text-[10px] uppercase text-text-muted tracking-tight">Stability</div>
          <div className="text-lg font-medium fontVariantNumeric: tabular-nums">{stabilityPct}%</div>
        </div>

        <div>
          <div className="text-[10px] uppercase text-text-muted tracking-tight">Peak RSS</div>
          <div className="text-lg font-medium fontVariantNumeric: tabular-nums">{rssMb} MB</div>
        </div>

        {!isHealthy && actionHint && (
          <div className={`ml-auto text-xs px-2 py-1 rounded border ${bgClass}`}>
            {actionHint}
          </div>
        )}
      </div>
    </div>
  )
}