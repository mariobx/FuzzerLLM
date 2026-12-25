import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { AlertTriangle, FileCode2, ScrollText, X } from "lucide-react";

import { DataTable } from "./DataTable";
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

function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "n/a";
  }
  return value.toLocaleString("en-US", { maximumFractionDigits: 1 });
}

function formatInteger(value: number): string {
  if (!Number.isFinite(value)) {
    return "n/a";
  }
  return Math.round(value).toLocaleString("en-US");
}

function formatPercent(value: number): string {
  if (!Number.isFinite(value)) {
    return "n/a";
  }
  return `${value.toFixed(1)}%`;
}

function stateTone(state: string): "ok" | "warn" | "err" | "info" | "idle" {
  const normalized = state.toLowerCase();
  if (normalized === "running" || normalized === "fuzzing") {
    return "ok";
  }
  if (normalized === "paused") {
    return "warn";
  }
  if (normalized === "error" || normalized === "crashed" || normalized === "failed") {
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

export function OverviewView({
  aggregate,
  workers,
  crashes,
  timeSeries,
  selectedTargetId,
}: OverviewViewProps) {
  const {
    setActiveTab,
    setSelectedTargetId,
    jumpToCrashes,
    jumpToCoverage,
    jumpToLogs,
  } = useWorkspace();

  const [windowKey, setWindowKey] = useState<WindowKey>("5m");

  const anomalies = aggregate?.anomalies ?? [];
  const hasAnomalies = anomalies.length > 0;

  const stability = aggregate ? aggregate.stability_pct : null;
  const stabilityTone: "default" | "ok" | "warn" =
    stability === null
      ? "default"
      : stability < STABILITY_THRESHOLD
        ? "warn"
        : "ok";

  const crashCount = crashes.length;

  const filteredSeries = useMemo<TelemetryPoint[]>(() => {
    const option = WINDOW_OPTIONS.find((candidate) => candidate.key === windowKey);
    if (!option || option.seconds === null || timeSeries.length === 0) {
      return timeSeries;
    }
    let latest = Number.NEGATIVE_INFINITY;
    for (const point of timeSeries) {
      if (point.t > latest) {
        latest = point.t;
      }
    }
    const cutoff = latest - option.seconds;
    return timeSeries.filter((point) => point.t >= cutoff);
  }, [timeSeries, windowKey]);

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
    () => crashes.map((crash) => crash.first_seen_ms / 1000),
    [crashes],
  );

  const scopedWorkers = useMemo<WorkerTelemetry[]>(() => {
    if (selectedTargetId === null) {
      return workers;
    }
    return workers.filter((worker) => worker.target_id === selectedTargetId);
  }, [workers, selectedTargetId]);

  const workerColumns = useMemo<ColumnDef<WorkerTelemetry, unknown>[]>(
    () => [
      {
        accessorKey: "worker_id",
        header: "Worker",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-[var(--text-primary)]">
            {row.original.worker_id}
          </span>
        ),
      },
      {
        accessorKey: "target_id",
        header: "Target",
        cell: ({ row }) => (
          <span className="text-[var(--text-secondary)]">
            {row.original.target_name ?? row.original.target_id}
          </span>
        ),
      },
      {
        accessorKey: "lane",
        header: "Lane",
        cell: ({ row }) => (
          <span className="text-[var(--text-secondary)]">{row.original.lane}</span>
        ),
      },
      {
        accessorKey: "language",
        header: "Language",
        cell: ({ row }) => (
          <span className="text-[var(--text-secondary)]">{row.original.language}</span>
        ),
      },
      {
        accessorKey: "state",
        header: "State",
        cell: ({ row }) => (
          <StatusDot tone={stateTone(row.original.state)} label={row.original.state} />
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
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => jumpToLogs(row.original.worker_id)}
              className="inline-flex h-6 items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
            >
              <ScrollText size={12} strokeWidth={1.8} aria-hidden="true" />
              Logs
            </button>
            <button
              type="button"
              onClick={() =>
                jumpToCoverage({ targetId: row.original.target_id, file: "" })
              }
              className="inline-flex h-6 items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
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

  return (
    <div className="flex flex-col">
      <ContextStrip tabId="overview" />

      <div className="space-y-3 p-3">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          <KpiTile
            label="Execs / sec"
            value={aggregate ? formatNumber(aggregate.execs_per_sec) : "n/a"}
            tone="info"
            helpKey="execs_per_sec"
          />
          <KpiTile
            label="Total Execs"
            value={aggregate ? formatInteger(aggregate.total_execs) : "n/a"}
            helpKey="total_execs"
          />
          <KpiTile
            label="Coverage Edges"
            value={aggregate ? formatInteger(aggregate.cov_edges) : "n/a"}
            tone="ok"
            helpKey="cov_edges"
            onClick={() => setActiveTab("coverage")}
          />
          <KpiTile
            label="Corpus Seeds"
            value={aggregate ? formatInteger(aggregate.corpus_count) : "n/a"}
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
          <div className="arena-surface rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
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
                  <span className="font-mono text-[11px] text-[var(--text-primary)]">
                    {anomaly.kind}
                  </span>
                  <span className="font-mono text-[11px] text-[var(--text-muted)]">
                    {anomaly.worker_id}
                  </span>
                  <span className="min-w-0 text-[var(--text-secondary)]">
                    {anomaly.message}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div
            role="group"
            aria-label="Time window"
            className="inline-flex items-center rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-0.5"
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
                      ? "h-6 rounded-sm bg-[var(--bg-elevated)] px-2.5 font-mono text-[11px] text-[var(--text-primary)]"
                      : "h-6 rounded-sm px-2.5 font-mono text-[11px] text-[var(--text-muted)] transition-colors hover:text-[var(--text-secondary)]"
                  }
                >
                  {option.label}
                </button>
              );
            })}
          </div>

          <div className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] text-[var(--text-secondary)]">
            {selectedTargetId === null ? (
              <span>All Targets</span>
            ) : (
              <>
                <span className="font-mono">Filtered: {selectedTargetId}</span>
                <button
                  type="button"
                  aria-label="Clear target filter"
                  title="Clear target filter"
                  onClick={() => setSelectedTargetId(null)}
                  className="inline-flex h-4 w-4 items-center justify-center rounded-sm text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                >
                  <X size={11} strokeWidth={1.8} aria-hidden="true" />
                </button>
              </>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
          <SyncedTimeChart
            title="Execs / sec"
            helpKey="execs_per_sec"
            timestamps={timestamps}
            seriesData={execsData}
            series={EXECS_SERIES}
            crashTimestamps={crashMarkers}
          />
          <SyncedTimeChart
            title="Coverage Edges"
            helpKey="cov_edges"
            timestamps={timestamps}
            seriesData={coverageData}
            series={COVERAGE_SERIES}
            crashTimestamps={crashMarkers}
          />
          <SyncedTimeChart
            title="Corpus Seeds"
            helpKey="corpus_count"
            timestamps={timestamps}
            seriesData={corpusData}
            series={CORPUS_SERIES}
          />
          <SyncedTimeChart
            title="Stability %"
            helpKey="stability_pct"
            unit="%"
            timestamps={timestamps}
            seriesData={stabilityData}
            series={STABILITY_SERIES}
            formatValue={formatPercent}
          />
        </div>

        <GlassCard
          title="Active Workers"
          subtitle={
            selectedTargetId === null
              ? "Live runners across all targets."
              : `Live runners for ${selectedTargetId}.`
          }
          compact
        >
          {scopedWorkers.length === 0 ? (
            <EmptyState
              title="No workers are reporting"
              description="Start a campaign from the Queue tab to see live runners here."
            />
          ) : (
            <DataTable<WorkerTelemetry>
              data={scopedWorkers}
              columns={workerColumns}
              getRowId={(row) => row.worker_id}
              emptyTitle="No workers are reporting"
              emptyDescription="Start a campaign from the Queue tab to see live runners here."
            />
          )}
        </GlassCard>
      </div>
    </div>
  );
}

export default OverviewView;
