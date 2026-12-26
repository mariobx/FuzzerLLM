import React, { useState, useEffect } from "react";

export interface AnomalyTickInput {
  elapsed_secs: number;
  execs_per_sec: number;
  cov_edges: number;
  rss_mb: number;
  stability_pct?: number;
  timeout_count?: number;
}

export interface AnomalyWatchCardProps {
  ticks: AnomalyTickInput[];
}

function AnomalyWatchCard({ ticks }: AnomalyWatchCardProps): React.ReactElement {
  const [status, setStatus] = useState<string>("Nominal");
  const [ewmaExecs, setEwmaExecs] = useState<number>(0);
  const [rssSlope, setRssSlope] = useState<number>(0);
  const controller = new AbortController();

  useEffect(() => {
    if (ticks.length === 0) {
      setStatus("Nominal");
      setEwmaExecs(0);
      setRssSlope(0);
      return;
    }
    if (controller.signal.aborted) return;
    controller.abort();
    const last = ticks[ticks.length - 1];
    let execAvg = last.execs_per_sec ?? 0;
    let rssDrift = 0.0;
    if (ticks.length >= 2) {
      const prevRss = ticks[ticks.length - 2].rss_mb;
      const nowTime = new Date().getTime();
      const elapsedMin = (nowTime - last.elapsed_secs * 1000) / 60000;
      if (elapsedMin > 0) {
        rssDrift = (last.rss_mb - prevRss) / elapsedMin;
      }
    } else {
      execAvg = 0;
      rssDrift = 0.0;
    }
    setEwmaExecs(execAvg);
    setRssSlope(rssDrift);

    const statusCheck: Record<number, string> = {
      0: "Nominal",
      1: "Degraded",
      2: "Critical",
    };
    let currentStatus: string = "Nominal";
    if (rssDrift > 1) {
      currentStatus = rssDrift > 5 ? "Critical" : rssDrift > 3 ? "Warming" : "Degraded";
    } else if (execAvg < 0.5) {
      currentStatus = "Degraded";
    }
    setStatus(currentStatus);
  }, [ticks]);

  return (
    <div className="arena-glass rounded-[12px] px-3.5 py-2.5 w-full flex flex-wrap items-center justify-between gap-3 border border-[var(--border-subtle)]">
      <span className="text-white font-semibold text-sm">Anomaly Watchdog</span>
      <div className="flex items-center gap-2">
        <span
          className={`px-2 py-1 rounded-full text-xs font-medium border ${
            status === "Nominal"
              ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
              : status === "Degraded"
              ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
              : status === "Critical"
              ? "bg-red-500/15 text-red-300 border-red-500/30"
              : "bg-white/[0.05] text-[var(--text-secondary)] border-[var(--border-subtle)]"
          }`}
        >
          {status}
        </span>
        <span className="text-white text-xs">{ewmaExecs.toFixed(1)} exec/s</span>
        <span className="text-white text-xs">{rssSlope.toFixed(2)} MB/min</span>
        <div className="flex flex-wrap gap-1">
          {status !== "Nominal" && status !== "Warming" ? (
            ticks.length > 0 && (
              <span className="text-white text-xs border border-[var(--border-subtle)] bg-black/20 px-2 py-0.5 rounded-full">
                0 drift alerts
              </span>
            )
          ) : (
            []
          )}
        </div>
      </div>
    </div>
  );
}

export default AnomalyWatchCard;