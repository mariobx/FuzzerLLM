import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import {
  AlertTriangle,
  ArrowLeft,
  FileCode2,
  FolderPlus,
  Layers,
  ScrollText,
  Sparkles,
} from "lucide-react";

import { DataTable } from "./DataTable";
import { RemediationAdvisorPanel } from "./RemediationAdvisorPanel";
import { MoptWeightsCard } from "./MoptWeightsCard";
import { CampaignForecastCard } from "./CampaignForecastCard";
import AnomalyWatchCard from "./AnomalyWatchCard";
import {
  ContextStrip,
  EmptyState,
  GlassCard,
  KpiTile,
  StatusDot,
} from "./primitives";
import { SyncedTimeChart } from "./charts/SyncedTimeChart";
import type { ChartSeriesDef } from "./charts/SyncedTimeChart";
import { useWorkspace } from "../lib/workspaceContext";
import { formatInteger, formatNumber, formatPercent } from "../lib/formatters";

export interface Anomaly {
  kind: string;
  worker_id: string;
  message: string;
  severity?: string;
}

export interface TelemetryPoint {
  t: number;
  execs_per_sec: number;
  total_execs: number;
  cov_edges: number;
  corpus_count: number;
  stability_pct: number;
}

export interface AggregateTelemetry {
  execs_per_sec: number;
  total_execs: number;
  cov_edges: number;
  corpus_count: number;
  stability_pct: number;
  anomalies?: Anomaly[] | null;
}

export interface WorkerTelemetry {
  worker_id: string;
  target_id: string;
  target_name?: string | null;
  lane: string;
  language: string;
  state: string;
  execs_per_sec: number;
  total_execs: number;
  cov_edges: number;
  corpus_count: number;
  rss_mb: number;
  stability_pct?: number;
}

export interface CrashSummary {
  crash_id: string;
  first_seen_ms: number;
  target_id?: string;
  severity?: string;
}

export interface OverviewViewProps {
  aggregate: AggregateTelemetry | null;
  workers: WorkerTelemetry[];
  crashes: CrashSummary[];
  timeSeries: TelemetryPoint[];
  selectedTargetId: string | null;
  targetTimeSeries?: TelemetryPoint[];
}

type WindowKey = "1m" | "5m" | "15m" | "all";

interface WindowOption {
  key: WindowKey;
  label: string;
  seconds: number | null;
}

const WINDOW_OPTIONS: WindowOption[] = [
  { key: "1m", label: "1m", seconds: 60 },
  { key: "5m", label: "5m", seconds: 300 },
  { key: "15m", label: "15m", seconds: 900 },
  { key: "all", label: "All", seconds: null },
];

const EXECS_SERIES: ChartSeriesDef[] = [
  { label: "Execs / sec", colorVar: "--chart-execs", fillAlpha: 0.12 },
];

const COVERAGE_SERIES: ChartSeriesDef[] = [
  { label: "Coverage Edges", colorVar: "--chart-cov", fillAlpha: 0.12 },
];

const CORPUS_SERIES: ChartSeriesDef[] = [
  { label: "Corpus Seeds", colorVar: "--chart-corpus", fillAlpha: 0.12 },
];

const STABILITY_SERIES: ChartSeriesDef[] = [
  { label: "Stability", colorVar: "--chart-warn", fillAlpha: 0.12 },
];

const STABILITY_THRESHOLD = 85;



function stateTone(state: string): "ok" | "warn" | "err" | "info" | "idle" {
  const normalized = state.toLowerCase();
  if (normalized === "running" || normalized === "fuzzing") {
    return "ok";
  }
  if (normalized === "paused") {
    return "warn";
  }
  if (
    normalized === "error" ||
    normalized === "crashed" ||
    normalized === "failed"
  ) {
    return "err";
  }
  if (normalized === "idle" || normalized === "stopped") {
    return "idle";
  }
  return "info";
}

function anomalyColor(severity: string | undefined): string {
  if (severity === undefined) {
    return "var(--status-warn)";
  }
  const normalized = severity.toLowerCase();
  if (
    normalized === "critical" ||
    normalized === "high" ||
    normalized === "err" ||
    normalized === "error"
  ) {
    return "var(--status-err)";
  }
  return "var(--status-warn)";
}

function computeScopedAggregate(
  scopedWorkers: WorkerTelemetry[],
  activeSeries: TelemetryPoint[],
  anomalies: Anomaly[],
): AggregateTelemetry | null {
  if (scopedWorkers.length === 0 && activeSeries.length === 0) {
    return null;
  }

  const workerIds = new Set(scopedWorkers.map((worker) => worker.worker_id));
  const scopedAnomalies = anomalies.filter((anomaly) =>
    workerIds.has(anomaly.worker_id),
  );

  const execsPerSec = scopedWorkers.reduce(
    (sum, worker) => sum + worker.execs_per_sec,
    0,
  );
  const totalExecs = scopedWorkers.reduce(
    (sum, worker) => sum + worker.total_execs,
    0,
  );

  const workerMaxCov =
    scopedWorkers.length > 0
      ? Math.max(...scopedWorkers.map((worker) => worker.cov_edges))
      : null;
  const workerMaxCorpus =
    scopedWorkers.length > 0
      ? Math.max(...scopedWorkers.map((worker) => worker.corpus_count))
      : null;

  const latestPoint =
    activeSeries.length > 0 ? activeSeries[activeSeries.length - 1] : null;

  const covEdges = workerMaxCov ?? latestPoint?.cov_edges ?? 0;
  const corpusCount = workerMaxCorpus ?? latestPoint?.corpus_count ?? 0;

  const activeWorkers = scopedWorkers.filter((worker) => {
    const normalized = worker.state.toLowerCase();
    return (
      normalized === "running" ||
      normalized === "fuzzing" ||
      normalized === "paused"
    );
  });

  let stabilityPct: number;
  if (activeWorkers.length > 0) {
    stabilityPct =
      activeWorkers.reduce(
        (sum, worker) => sum + (worker.stability_pct ?? 100),
        0,
      ) / activeWorkers.length;
  } else if (latestPoint) {
    stabilityPct = latestPoint.stability_pct;
  } else {
    stabilityPct = 100;
  }

  return {
    execs_per_sec: execsPerSec,
    total_execs: totalExecs,
    cov_edges: covEdges,
    corpus_count: corpusCount,
    stability_pct: stabilityPct,
    anomalies: scopedAnomalies,
  };
}

export function OverviewView({
  aggregate,
  workers,
  crashes,
  timeSeries,
  selectedTargetId,
  targetTimeSeries,
}: OverviewViewProps) {
  const {
    setActiveTab,
    setSelectedTargetId,
    jumpToCrashes,
    jumpToCoverage,
    jumpToLogs,
  } = useWorkspace();

  const [windowKey, setWindowKey] = useState<WindowKey>("5m");

  const isScoped = selectedTargetId !== null;

  const scopedWorkers = useMemo<WorkerTelemetry[]>(() => {
    if (selectedTargetId === null) {
      return workers;
    }
    return workers.filter((worker) => worker.target_id === selectedTargetId);
  }, [workers, selectedTargetId]);

  const scopedCrashes = useMemo<CrashSummary[]>(() => {
    if (selectedTargetId === null) {
      return crashes;
    }
    return crashes.filter((crash) => crash.target_id === selectedTargetId);
  }, [crashes, selectedTargetId]);

  const activeSeries = useMemo<TelemetryPoint[]>(() => {
    if (
      selectedTargetId !== null &&
      targetTimeSeries &&
      targetTimeSeries.length > 0
    ) {
      return targetTimeSeries;
    }
    return timeSeries;
  }, [selectedTargetId, targetTimeSeries, timeSeries]);

  const ownAnomalies = useMemo<Anomaly[]>(
    () => aggregate?.anomalies ?? [],
    [aggregate],
  );

  const scopedAggregate = useMemo<AggregateTelemetry | null>(() => {
    if (selectedTargetId === null) {
      return aggregate;
    }
    if (scopedWorkers.length === 0) {
      return null;
    }
    return computeScopedAggregate(scopedWorkers, activeSeries, ownAnomalies);
  }, [
    selectedTargetId,
    aggregate,
    scopedWorkers,
    activeSeries,
    ownAnomalies,
  ]);

  const effectiveAggregate = selectedTargetId !== null ? scopedAggregate : aggregate;

  const anomalies = effectiveAggregate?.anomalies ?? [];
  const hasAnomalies = anomalies.length > 0;

  const stability = effectiveAggregate ? effectiveAggregate.stability_pct : null;
  const stabilityTone: "default" | "ok" | "warn" =
    stability === null
      ? "default"
      : stability < STABILITY_THRESHOLD
        ? "warn"
        : "ok";

  const crashCount = scopedCrashes.length;

  const activeWorkerCount = useMemo(
    () =>
      scopedWorkers.filter((worker) => {
        const normalized = worker.state.toLowerCase();
        return normalized === "running" || normalized === "fuzzing";
      }).length,
    [scopedWorkers],
  );

  const filteredSeries = useMemo<TelemetryPoint[]>(() => {
    const option = WINDOW_OPTIONS.find(
      (candidate) => candidate.key === windowKey,
    );
    if (!option || option.seconds === null || activeSeries.length === 0) {
      return activeSeries;
    }
    let latest = Number.NEGATIVE_INFINITY;
    for (const point of activeSeries) {
      if (point.t > latest) {
        latest = point.t;
      }
    }
    const cutoff = latest - option.seconds;
    return activeSeries.filter((point) => point.t >= cutoff);
  }, [activeSeries, windowKey]);

  const timestamps = useMemo<number[]>(
    () => filteredSeries.map((point) => point.t),
    [filteredSeries],
  );

  const execsData = useMemo<number[][]>(
    () => [filteredSeries.map((point) => point.execs_per_sec)],
    [filteredSeries],
  );

  const coverageData = useMemo<number[][]>(
    () => [filteredSeries.map((point) => point.cov_edges)],
    [filteredSeries],
  );

  const corpusData = useMemo<number[][]>(
    () => [filteredSeries.map((point) => point.corpus_count)],
    [filteredSeries],
  );

  const stabilityData = useMemo<number[][]>(
    () => [filteredSeries.map((point) => point.stability_pct)],
    [filteredSeries],
  );

  const crashMarkers = useMemo<number[]>(
    () => scopedCrashes.map((crash) => crash.first_seen_ms / 1000),
    [scopedCrashes],
  );

  const workerColumns = useMemo<ColumnDef<WorkerTelemetry, unknown>[]>(
    () => [
      {
        accessorKey: "worker_id",
        header: "Worker",
        cell: ({ row }) => (
          <span className="block max-w-[140px] truncate font-mono text-[11px] text-[var(--text-primary)]" title={row.original.worker_id}>
            {row.original.worker_id}
          </span>
        ),
      },
      {
        accessorKey: "target_id",
        header: "Target",
        cell: ({ row }) => (
          <span className="block max-w-[130px] truncate text-[11px] text-[var(--text-secondary)]" title={row.original.target_name ?? row.original.target_id}>
            {row.original.target_name ?? row.original.target_id}
          </span>
        ),
      },
      {
        accessorKey: "lane",
        header: "Lane",
        cell: ({ row }) => (
          <span className="block max-w-[96px] truncate text-[11px] text-[var(--text-secondary)]" title={row.original.lane}>
            {row.original.lane}
          </span>
        ),
      },
      {
        accessorKey: "language",
        header: "Language",
        cell: ({ row }) => (
          <span className="text-[var(--text-secondary)]">
            {row.original.language}
          </span>
        ),
      },
      {
        accessorKey: "state",
        header: "State",
        cell: ({ row }) => (
          <StatusDot
            tone={stateTone(row.original.state)}
            label={row.original.state}
          />
        ),
      },
      {
        accessorKey: "execs_per_sec",
        header: "Execs/s",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-primary)]">
            {formatInteger(row.original.execs_per_sec)}
          </span>
        ),
      },
      {
        accessorKey: "total_execs",
        header: "Total Execs",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-primary)]">
            {formatInteger(row.original.total_execs)}
          </span>
        ),
      },
      {
        accessorKey: "cov_edges",
        header: "Edges",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-primary)]">
            {formatInteger(row.original.cov_edges)}
          </span>
        ),
      },
      {
        accessorKey: "corpus_count",
        header: "Corpus",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-primary)]">
            {formatInteger(row.original.corpus_count)}
          </span>
        ),
      },
      {
        accessorKey: "rss_mb",
        header: "RSS (MB)",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-primary)]">
            {formatNumber(row.original.rss_mb)}
          </span>
        ),
      },
      {
        id: "actions",
        header: "Actions",
        cell: ({ row }) => (
          <div className="flex items-center gap-1 whitespace-nowrap">
            <button
              type="button"
              onClick={() => jumpToLogs(row.original.worker_id)}
              className="inline-flex h-6 items-center gap-1 rounded-md border border-[var(--border-subtle)] px-1.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
            >
              <ScrollText size={12} strokeWidth={1.8} aria-hidden="true" />
              Logs
            </button>
            <button
              type="button"
              onClick={() =>
                jumpToCoverage({ targetId: row.original.target_id, file: "" })
              }
              className="inline-flex h-6 items-center gap-1 rounded-md border border-[var(--border-subtle)] px-1.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
            >
              <FileCode2 size={12} strokeWidth={1.8} aria-hidden="true" />
              Coverage
            </button>
          </div>
        ),
      },
    ],
    [jumpToLogs, jumpToCoverage],
  );

  const anomalyTicks = useMemo(() => activeSeries.map((pt, idx) => ({ elapsed_secs: pt.t ?? idx * 20, execs_per_sec: pt.execs_per_sec, cov_edges: pt.cov_edges, rss_mb: scopedWorkers.reduce((s, w) => s + (w.rss_mb ?? 0), 0), stability_pct: pt.stability_pct, timeout_count: scopedWorkers.reduce((s, w) => s + (Number(Reflect.get(w, "timeout_count") ?? Reflect.get(w, "timeouts") ?? 0)), 0) })), [activeSeries, scopedWorkers]);
  const hasSeries = filteredSeries.length > 0;

  return (
    <div className="flex flex-col">
      <ContextStrip tabId="overview" />

      <div className="space-y-3 p-3">
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3"><RemediationAdvisorPanel targetId={selectedTargetId} /><MoptWeightsCard targetId={selectedTargetId} /><CampaignForecastCard totalExecs={scopedAggregate?.total_execs ?? 0} observedEdges={scopedAggregate?.cov_edges ?? 0} /></div>
        <AnomalyWatchCard ticks={anomalyTicks} />
        {isScoped ? (
          <div className="arena-glass rounded-[12px] px-3 py-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2">
                <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-[var(--bg-elevated)] text-[var(--accent-primary)]">
                  <Layers size={13} strokeWidth={1.8} aria-hidden="true" />
                </span>
                <div className="min-w-0">
                  <div className="flex items-center gap-1 whitespace-nowrap">
                    <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      Scope
                    </span>
                    <span className="font-mono text-[12px] font-semibold text-[var(--text-primary)]">
                      {selectedTargetId}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11px] leading-4 text-[var(--text-muted)]">
                    {scopedWorkers.length} worker
                    {scopedWorkers.length === 1 ? "" : "s"} ·{" "}
                    {activeWorkerCount} active · {scopedCrashes.length} crash
                    {scopedCrashes.length === 1 ? "" : "es"}
                  </div>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    setActiveTab("coverage");
                  }}
                  className="inline-flex h-7 items-center gap-1 rounded-md border border-[var(--border-subtle)] px-1.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                >
                  <FileCode2 size={12} strokeWidth={1.8} aria-hidden="true" />
                  Open Coverage
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setActiveTab("corpus");
                  }}
                  className="inline-flex h-7 items-center gap-1 rounded-md border border-[var(--border-subtle)] px-1.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                >
                  <FolderPlus size={12} strokeWidth={1.8} aria-hidden="true" />
                  Open Corpus
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setActiveTab("synthesis");
                  }}
                  className="inline-flex h-7 items-center gap-1 rounded-md border border-[var(--border-subtle)] px-1.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                >
                  <Sparkles size={12} strokeWidth={1.8} aria-hidden="true" />
                  Synthesize Seeds
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedTargetId(null)}
                  className="inline-flex h-7 items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 text-[11px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                >
                  <ArrowLeft size={12} strokeWidth={1.8} aria-hidden="true" />
                  Back to All Targets
                </button>
              </div>
            </div>
          </div>
        ) : null}

        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          <KpiTile
            label="Execs / sec"
            value={
              effectiveAggregate
                ? formatNumber(effectiveAggregate.execs_per_sec)
                : "n/a"
            }
            tone="info"
            helpKey="execs_per_sec"
          />
          <KpiTile
            label="Total Execs"
            value={
              effectiveAggregate
                ? formatInteger(effectiveAggregate.total_execs)
                : "n/a"
            }
            helpKey="total_execs"
          />
          <KpiTile
            label="Coverage Edges"
            value={
              effectiveAggregate
                ? formatInteger(effectiveAggregate.cov_edges)
                : "n/a"
            }
            tone="ok"
            helpKey="cov_edges"
            onClick={() => setActiveTab("coverage")}
          />
          <KpiTile
            label="Corpus Seeds"
            value={
              effectiveAggregate
                ? formatInteger(effectiveAggregate.corpus_count)
                : "n/a"
            }
            helpKey="corpus_count"
            onClick={() => setActiveTab("corpus")}
          />
          <KpiTile
            label="Unique Crashes"
            value={formatInteger(crashCount)}
            helpKey="severity"
            tone={crashCount > 0 ? "err" : "default"}
            onClick={() => jumpToCrashes()}
          />
          <KpiTile
            label="Stability"
            value={stability === null ? "n/a" : formatPercent(stability)}
            helpKey="stability_pct"
            tone={stabilityTone}
          />
        </div>

        {hasAnomalies ? (
          <div className="arena-glass rounded-[12px] overflow-hidden">
            <ul className="divide-y divide-[var(--border-subtle)]">
              {anomalies.map((anomaly, index) => (
                <li
                  key={`${anomaly.kind}-${anomaly.worker_id}-${index}`}
                  className="flex items-start gap-2 border-l px-3 py-2 text-[12px] leading-5"
                  style={{ borderLeftColor: anomalyColor(anomaly.severity) }}
                >
                  <AlertTriangle
                    size={13}
                    strokeWidth={1.8}
                    aria-hidden="true"
                    className="mt-0.5 shrink-0"
                    style={{ color: anomalyColor(anomaly.severity) }}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1 whitespace-nowrap">
                      <span className="font-medium text-[var(--text-primary)]">
                        {anomaly.kind}
                      </span>
                      <span className="font-mono text-[11px] text-[var(--text-muted)]">
                        {anomaly.worker_id}
                      </span>
                    </div>
                    <p className="text-[var(--text-secondary)]">
                      {anomaly.message}
                    </p>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        <div className="flex items-center justify-between gap-2">
          <div className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
            {isScoped ? "Target Charts" : "All Targets Charts"}
          </div>
          <div
            role="group"
            aria-label="Time window"
            className="inline-flex items-center rounded-md border border-[var(--border-subtle)] overflow-hidden"
          >
            {WINDOW_OPTIONS.map((option) => {
              const active = option.key === windowKey;
              return (
                <button
                  key={option.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setWindowKey(option.key)}
                  className={
                    active
                      ? "h-7 px-2.5 text-[11px] font-medium bg-[var(--bg-elevated)] text-[var(--text-primary)]"
                      : "h-7 px-2.5 text-[11px] text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
                  }
                >
                  {option.label}
                </button>
              );
            })}
          </div>
        </div>

        {hasSeries ? (
          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <GlassCard
              title="Execs / sec"
              helpKey="execs_per_sec"
              compact
            >
              <SyncedTimeChart
                timestamps={timestamps}
                seriesData={execsData}
                series={EXECS_SERIES}
                markers={crashMarkers}
                height={140}
              />
            </GlassCard>
            <GlassCard
              title="Coverage Edges"
              helpKey="cov_edges"
              compact
            >
              <SyncedTimeChart
                timestamps={timestamps}
                seriesData={coverageData}
                series={COVERAGE_SERIES}
                markers={crashMarkers}
                height={140}
              />
            </GlassCard>
            <GlassCard
              title="Corpus Seeds"
              helpKey="corpus_count"
              compact
            >
              <SyncedTimeChart
                timestamps={timestamps}
                seriesData={corpusData}
                series={CORPUS_SERIES}
                markers={crashMarkers}
                height={140}
              />
            </GlassCard>
            <GlassCard
              title="Stability"
              helpKey="stability_pct"
              compact
            >
              <SyncedTimeChart
                timestamps={timestamps}
                seriesData={stabilityData}
                series={STABILITY_SERIES}
                markers={crashMarkers}
                height={140}
              />
            </GlassCard>
          </div>
        ) : (
          <GlassCard compact>
            <EmptyState
              title="No telemetry yet"
              description="Charts will populate as soon as workers report telemetry."
            />
          </GlassCard>
        )}

        <GlassCard
          title={isScoped ? "Active Workers" : "Active Workers"}
          subtitle={
            isScoped
              ? `${scopedWorkers.length} worker${
                  scopedWorkers.length === 1 ? "" : "s"
                } scoped to ${selectedTargetId}`
              : `${scopedWorkers.length} worker${
                  scopedWorkers.length === 1 ? "" : "s"
                } across all targets`
          }
          compact
        >
          {scopedWorkers.length > 0 ? (
            <DataTable
              columns={workerColumns}
              data={scopedWorkers}
              getRowId={(row) => row.worker_id}
            />
          ) : (
            <EmptyState
              title="No workers"
              description={
                isScoped
                  ? "No workers are currently reporting for this target."
                  : "No workers have reported yet."
              }
            />
          )}
        </GlassCard>
      </div>
    </div>
  );
}