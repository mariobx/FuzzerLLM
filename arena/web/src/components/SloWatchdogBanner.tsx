import React from 'react'

export interface SloWatchdogBannerProps {
  execsPerSec: number
  stabilityPct: number
  rssMb: number
  ramTotalMb?: number
  plateauSecs?: number
}

export function SloWatchdogBanner({
  execsPerSec,
  stabilityPct,
  rssMb,
  ramTotalMb,
  plateauSecs = 0
}: SloWatchdogBannerProps): React.ReactElement {
  const hasTotal = typeof ramTotalMb === 'number' && ramTotalMb > 0
  const memOk = hasTotal ? rssMb / (ramTotalMb as number) < 0.92 : rssMb <= 4096
  const memLabel = hasTotal
    ? `${(rssMb / 1024).toFixed(1)} / ${((ramTotalMb as number) / 1024).toFixed(1)} GB (${Math.round(
        (rssMb / (ramTotalMb as number)) * 100
      )}%)`
    : `${Math.round(rssMb)} MB`

  const isHealthy = stabilityPct >= 85 && memOk && plateauSecs <= 600
  const statusText = isHealthy ? 'Healthy' : 'SLO Alert'
  const pillColor = isHealthy ? 'var(--chart-cov)' : 'var(--accent-primary)'

  const statCell = (label: string, value: string): React.ReactElement => (
    <div className="flex flex-col gap-0.5 min-w-0">
      <span className="text-[10px] uppercase tracking-wide text-text-muted truncate">{label}</span>
      <span
        className="text-base font-medium text-text-primary truncate"
        style={{ fontVariantNumeric: 'tabular-nums' }}
      >
        {value}
      </span>
    </div>
  )

  return (
    <div
      className="arena-glass rounded-[12px] p-4 w-full"
      style={{
        border: '1px solid var(--border-subtle)',
        background: 'var(--bg-surface)'
      }}
    >
      <div className="flex items-center justify-between mb-3 gap-3">
        <h4 className="font-semibold text-sm text-text-primary">Campaign SLO Watchdog</h4>
        <span
          className="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium border"
          style={{
            color: pillColor,
            borderColor: pillColor,
            background: 'transparent'
          }}
        >
          {statusText}
        </span>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {statCell('Throughput', `${execsPerSec} exec/s`)}
        {statCell('Stability', `${stabilityPct}%`)}
        {statCell('Host / Worker Memory', memLabel)}
        {statCell('Plateau', `${plateauSecs}s`)}
      </div>
    </div>
  )
}