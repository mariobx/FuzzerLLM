import { useEffect, useState } from "react";

export interface ProfileLaneSampleInput {
  lane_id: string;
  engine: string;
  sanitizer?: string;
  execs_per_sec: number;
  cpu_pct: number;
  rss_mb?: number;
}

export interface ThroughputProfileCardProps { samples: ProfileLaneSampleInput[]; }

interface ProfileResponse {
  aggregate_execs_per_sec: number;
  mean_latency_us: number;
  sanitizer_overhead_ratio: number;
  cpu_saturation_pct: number;
  bottleneck: "balanced" | "cpu_bound" | "io_stalled" | "sanitizer_overhead" | "memory_bandwidth";
  recommendation: string;
}

const BADGE_CLASSES: Record<ProfileResponse["bottleneck"], string> = {
  balanced: "border-emerald-500/30 bg-emerald-500/15 text-emerald-300",
  cpu_bound: "border-amber-500/30 bg-amber-500/15 text-amber-300",
  io_stalled: "border-amber-500/30 bg-amber-500/15 text-amber-300",
  sanitizer_overhead: "border-red-500/30 bg-red-500/15 text-red-300",
  memory_bandwidth: "border-red-500/30 bg-red-500/15 text-red-300",
};

const DEFAULT_RESPONSE: ProfileResponse = {
  aggregate_execs_per_sec: 0,
  mean_latency_us: 0,
  sanitizer_overhead_ratio: 0,
  cpu_saturation_pct: 0,
  bottleneck: "balanced",
  recommendation: "No samples collected",
};

export function ThroughputProfileCard({ samples }: ThroughputProfileCardProps): React.ReactElement {
  const [data, setData] = useState<ProfileResponse>(DEFAULT_RESPONSE);

  useEffect(() => {
    const controller = new AbortController();
    if (samples.length > 0) {
      fetch("/api/v1/telemetry/profile", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ samples: samples.slice(0, 16) }),
        signal: controller.signal,
      })
        .then((res) => {
          if (!res.ok) throw new Error(String(res.status));
          return res.json() as Promise<ProfileResponse>;
        })
        .then(setData)
        .catch(() => setData(DEFAULT_RESPONSE));
    } else {
      setData(DEFAULT_RESPONSE);
    }
    return () => controller.abort();
  }, [samples]);

  const badgeClass = BADGE_CLASSES[data.bottleneck];

  return (
    <div className="arena-glass flex w-full flex-wrap items-center justify-between gap-3 rounded-[12px] border border-[var(--border-subtle)] px-4 py-3">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <h3 className="truncate text-xs font-semibold text-[var(--text-primary)]">
          Execution Throughput Profiler
        </h3>
        <span className={`inline-flex items-center rounded-full border px-2 py-1 text-[10px] ${badgeClass}`}>
          {data.bottleneck.replace(/_/g, "-")}
        </span>
        <p className="truncate text-[10px] text-[var(--text-muted)]">{data.recommendation}</p>
      </div>
      <div className="flex flex-wrap items-center gap-3 font-mono tabular-nums text-[10px] text-[var(--text-secondary)]">
        <span>exec/s: {data.aggregate_execs_per_sec.toFixed(1)}</span>
        <span>latency us: {data.mean_latency_us.toFixed(0)}</span>
        <span>ASan overhead x: {data.sanitizer_overhead_ratio.toFixed(2)}</span>
        <span>CPU %: {data.cpu_saturation_pct.toFixed(0)}</span>
      </div>
    </div>
  );
}