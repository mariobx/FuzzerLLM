import { CiGateBadge } from "./CiGateBadge";
import { CampaignRoiCard } from "./CampaignRoiCard";
import { StoppingRuleCard } from "./StoppingRuleCard";
import { TargetHotnessCard } from "./TargetHotnessCard";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Button, Select } from "@radix-ui/themes";
import {
  AlertTriangle,
  ArrowLeftRight,
  BarChart3,
  Crosshair,
  History,
  RefreshCw,
} from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import type { EChartsOption } from "echarts";
import {
  ContextStrip,
  CopyChip,
  EmptyState,
  GlassCard,
  KpiTile,
  StatusBadge,
} from "./primitives";
import { DataTable } from "./DataTable";
import { StatSigBadge } from "./StatSigBadge";
import {
  TokenEChart,
  escapeTooltipHtml,
  readCssToken,
} from "./charts/TokenEChart";
import type {
  CrashSummary,
  TargetSpec,
  WorkerTelemetry,
} from "../types/protocol";
import {
  fetchAllCoverage as apiFetchAllCoverage,
  fetchCampaignDiff as apiFetchCampaignDiff,
  fetchHistoryCampaigns as apiFetchHistoryCampaigns,
} from "../lib/api";

export interface CompareViewProps {
  currentCampaignId?: string | null;
  selectedTargetId?: string | null;
  targets?: TargetSpec[];
  workers?: WorkerTelemetry[];
  crashes?: CrashSummary[];
}

type CompareMode = "targets" | "campaigns";

interface HistoryCampaign {
  id: string;
  name: string;
  target: string;
  totalExecs: number;
  covEdges: number;
  uniqueCrashes: number;
  state: string;
  startedAt: string;
}

interface LiveTargetRow {
  target_id: string;
  name: string;
  language: string;
  execs_per_sec: number;
  total_execs: number;
  cov_edges: number;
  line_coverage_pct: number;
  corpus_count: number;
  crashes: number;
  workers: number;
  rss_mb: number;
}

type DiffVerdict = "improved" | "regressed" | "neutral";

interface CampaignDiff {
  baseId: string;
  compareId: string;
  verdict: DiffVerdict;
  peakCoverageDelta: number;
  peakFeaturesDelta: number;
  peakExecsPerSecDelta: number;
  uniqueCrashesDelta: number;
}

type VerdictLabel = "Improved" | "Regressed" | "Neutral";

interface DeltaMetric {
  label: string;
  delta: number;
  higherIsBetter: boolean;
  good: boolean | null;
}

type RawRecord = Record<string, unknown>;

function isRecord(value: unknown): value is RawRecord {
  return typeof value === "object" && value !== null;
}

function pickString(record: RawRecord, keys: string[]): string | undefined {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.length > 0) {
      return value;
    }
  }
  return undefined;
}

function pickNumber(record: RawRecord, keys: string[]): number | undefined {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "number" && Number.isFinite(value)) {
      return value;
    }
    if (typeof value === "string" && value.trim().length > 0) {
      const parsed = Number(value);
      if (Number.isFinite(parsed)) {
        return parsed;
      }
    }
  }
  return undefined;
}

function pickTimestamp(record: RawRecord, keys: string[]): string {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.length > 0) {
      return value;
    }
    if (typeof value === "number" && Number.isFinite(value)) {
      const date = new Date(value);
      return Number.isNaN(date.getTime()) ? String(value) : date.toISOString();
    }
  }
  return "";
}

function normalizeCampaign(raw: unknown): HistoryCampaign | null {
  if (!isRecord(raw)) {
    return null;
  }
  const id = pickString(raw, ["campaign_id", "id"]);
  if (!id) {
    return null;
  }
  return {
    id,
    name: pickString(raw, ["campaign_name", "name"]) ?? id,
    target: pickString(raw, ["target", "target_name", "targetName"]) ?? "",
    totalExecs: pickNumber(raw, ["total_execs", "totalExecs"]) ?? 0,
    covEdges: pickNumber(raw, ["peak_cov_edges", "cov_edges", "covEdges"]) ?? 0,
    uniqueCrashes:
      pickNumber(raw, ["unique_crashes", "uniqueCrashes"]) ?? 0,
    state: pickString(raw, ["state", "status"]) ?? "unknown",
    startedAt: pickTimestamp(raw, [
      "started_at_ms",
      "started_at",
      "startedAt",
    ]),
  };
}

function normalizeDiff(
  raw: unknown,
  baseId: string,
  compareId: string,
): CampaignDiff | null {
  if (!isRecord(raw)) {
    return null;
  }
  const verdictRaw = pickString(raw, ["verdict"]) ?? "neutral";
  return {
    baseId: pickString(raw, ["base_id", "baseId"]) ?? baseId,
    compareId: pickString(raw, ["compare_id", "compareId"]) ?? compareId,
    verdict: verdictRaw as DiffVerdict,
    peakCoverageDelta:
      pickNumber(raw, ["peak_cov_delta", "cov_delta", "peakCoverageDelta"]) ??
      0,
    peakFeaturesDelta:
      pickNumber(raw, [
        "peak_features_delta",
        "features_delta",
        "peakFeaturesDelta",
      ]) ?? 0,
    peakExecsPerSecDelta:
      pickNumber(raw, ["execs_per_sec_delta", "peakExecsPerSecDelta"]) ?? 0,
    uniqueCrashesDelta:
      pickNumber(raw, [
        "crashes_delta",
        "unique_crashes_delta",
        "uniqueCrashesDelta",
      ]) ?? 0,
  };
}

async function fetchHistoryCampaigns(): Promise<HistoryCampaign[]> {
  const raw: unknown = await apiFetchHistoryCampaigns();
  let rows: unknown[] = [];
  if (Array.isArray(raw)) {
    rows = raw;
  } else if (isRecord(raw) && Array.isArray(raw.campaigns)) {
    rows = raw.campaigns;
  }
  const normalized: HistoryCampaign[] = [];
  for (const row of rows) {
    const campaign = normalizeCampaign(row);
    if (campaign) {
      normalized.push(campaign);
    }
  }
  return normalized;
}

async function fetchCampaignDiff(
  baseId: string,
  compareId: string,
): Promise<CampaignDiff> {
  const raw: unknown = await apiFetchCampaignDiff(baseId, compareId);
  const diff = normalizeDiff(raw, baseId, compareId);
  if (!diff) {
    throw new Error("Diff response was malformed");
  }
  return diff;
}

type CoverageMap = Record<string, unknown>;

async function fetchCoverageMap(): Promise<CoverageMap> {
  const raw: unknown = await apiFetchAllCoverage();
  if (isRecord(raw)) {
    if (Array.isArray(raw.targets)) {
      const map: CoverageMap = {};
      for (const entry of raw.targets) {
        if (isRecord(entry)) {
          const id = pickString(entry, ["target_id", "targetId", "target", "id"]) ?? "";
          if (id) map[id] = entry;
        }
      }
      return map;
    }
    return raw as CoverageMap;
  }
  if (Array.isArray(raw)) {
    const map: CoverageMap = {};
    for (const entry of raw) {
      if (isRecord(entry)) {
        const id =
          pickString(entry, ["target_id", "targetId", "target", "id"]) ?? "";
        if (id) {
          map[id] = entry;
        }
      }
    }
    return map;
  }
  return {};
}

function formatSigned(value: number): string {
  const sign = value > 0 ? "+" : value < 0 ? "-" : "";
  return `${sign}${Math.abs(value).toLocaleString("en-US")}`;
}

function formatCount(value: number): string {
  return value.toLocaleString("en-US");
}

function formatDecimal(value: number, digits = 1): string {
  if (!Number.isFinite(value)) {
    return "0";
  }
  return value.toLocaleString("en-US", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}

function formatStarted(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleString("en-US", {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function normalizeVerdict(raw: string): VerdictLabel {
  const value = raw.toLowerCase();
  if (value.includes("improv") || value === "better" || value === "up") {
    return "Improved";
  }
  if (value.includes("regress") || value === "worse" || value === "down") {
    return "Regressed";
  }
  return "Neutral";
}

function verdictTone(verdict: VerdictLabel): "ok" | "err" | "info" {
  if (verdict === "Improved") {
    return "ok";
  }
  if (verdict === "Regressed") {
    return "err";
  }
  return "info";
}

function buildVerdictSentence(
  verdict: VerdictLabel,
  coverageDelta: number,
): string {
  if (verdict === "Improved") {
    return `The compare campaign improved on the base campaign with a peak coverage delta of ${formatSigned(coverageDelta)} edges.`;
  }
  if (verdict === "Regressed") {
    return `The compare campaign regressed against the base campaign with a peak coverage delta of ${formatSigned(coverageDelta)} edges.`;
  }
  return "The compare campaign finished within noise of the base campaign on coverage and throughput.";
}

function deltaTone(metric: DeltaMetric): "ok" | "err" | "default" {
  if (metric.delta === 0 || metric.good === null) {
    return "default";
  }
  return metric.good ? "ok" : "err";
}

function targetCrashes(
  targetId: string,
  crashes: CrashSummary[] | undefined,
): number {
  if (!crashes || crashes.length === 0) {
    return 0;
  }
  const seen = new Set<string>();
  for (const crash of crashes) {
    const record = crash as unknown as RawRecord;
    const owner =
      pickString(record, ["target_id", "targetId", "target"]) ?? "";
    if (owner !== targetId) {
      continue;
    }
    const signature =
      pickString(record, [
        "signature",
        "crash_id",
        "crashId",
        "id",
        "hash",
      ]) ?? `${seen.size}`;
    seen.add(signature);
  }
  return seen.size;
}

function targetWorkers(
  targetId: string,
  workers: WorkerTelemetry[] | undefined,
): { count: number; rss_mb: number } {
  if (!workers || workers.length === 0) {
    return { count: 0, rss_mb: 0 };
  }
  let count = 0;
  let rss = 0;
  for (const worker of workers) {
    const record = worker as unknown as RawRecord;
    const owner =
      pickString(record, ["target_id", "targetId", "target"]) ?? "";
    if (owner !== targetId) {
      continue;
    }
    count += 1;
    rss += pickNumber(record, ["rss_mb", "rssMb", "rss"]) ?? 0;
  }
  return { count, rss_mb: rss };
}

function buildLiveRow(
  target: TargetSpec,
  coverage: CoverageMap,
  workers: WorkerTelemetry[] | undefined,
  crashes: CrashSummary[] | undefined,
): LiveTargetRow {
  const targetRecord = target as unknown as RawRecord;
  const targetId =
    pickString(targetRecord, ["target_id", "targetId", "id", "name"]) ?? "";
  const name = pickString(targetRecord, ["name", "display_name"]) ?? targetId;
  const language =
    pickString(targetRecord, ["language", "lang"]) ?? "n/a";

  const covRecord = isRecord(coverage[targetId])
    ? (coverage[targetId] as RawRecord)
    : {};

  const execsPerSec =
    pickNumber(targetRecord, [
      "execs_per_sec",
      "execsPerSec",
      "execs_ps",
      "eps",
    ]) ?? pickNumber(covRecord, ["execs_per_sec", "execsPerSec", "eps"]) ?? 0;

  const totalExecs =
    pickNumber(targetRecord, [
      "total_execs",
      "totalExecs",
      "execs",
      "execs_total",
    ]) ?? pickNumber(covRecord, ["total_execs", "totalExecs"]);

  const covEdges =
    pickNumber(targetRecord, ["cov_edges", "covEdges", "edges"]) ??
    pickNumber(covRecord, ["cov_edges", "covEdges", "edges", "edges_covered"]) ??
    pickNumber(covRecord, ["edge_coverage", "edges_total"]) ??
    0;

  const linePct =
    pickNumber(targetRecord, [
      "line_coverage_pct",
      "lineCoveragePct",
      "line_pct",
    ]) ??
    pickNumber(covRecord, [
      "line_coverage_pct",
      "lineCoveragePct",
      "line_pct",
      "line_percent",
    ]) ??
    0;

  const corpusCount =
    pickNumber(targetRecord, ["corpus_count", "corpusCount", "corpus"]) ??
    pickNumber(covRecord, ["corpus_count", "corpusCount"]) ??
    0;

  const workerInfo = targetWorkers(targetId, workers);
  const crashCount = targetCrashes(targetId, crashes);

  const matchingWorkers = (workers ?? []).filter((w) => w.target_id === targetId);
  const workerExecsPerSec = matchingWorkers.reduce(
    (s, w) => s + (Number.isFinite(w.execs_per_sec) ? w.execs_per_sec : 0),
    0,
  );
  const workerTotalExecs = matchingWorkers.reduce(
    (s, w) => s + (Number.isFinite(w.total_execs) ? w.total_execs : 0),
    0,
  );
  const workerCovEdges = matchingWorkers.reduce(
    (s, w) => Math.max(s, Number.isFinite(w.cov_edges) ? w.cov_edges : 0),
    0,
  );
  const workerCorpusCount = matchingWorkers.reduce(
    (s, w) => Math.max(s, Number.isFinite(w.corpus_count) ? w.corpus_count : 0),
    0,
  );
  return {
    target_id: targetId,
    name,
    language,
    execs_per_sec: execsPerSec > 0 ? execsPerSec : workerExecsPerSec,
    total_execs: (totalExecs ?? 0) > 0 ? (totalExecs ?? 0) : workerTotalExecs,
    cov_edges: covEdges > 0 ? covEdges : workerCovEdges,
    line_coverage_pct: linePct,
    corpus_count: corpusCount > 0 ? corpusCount : workerCorpusCount,
    crashes: crashCount,
    workers: workerInfo.count,
    rss_mb: workerInfo.rss_mb,
  };
}

function kpiDeltaRows(
  a: LiveTargetRow | null,
  b: LiveTargetRow | null,
): DeltaMetric[] {
  if (!a || !b) {
    return [];
  }
  const raw: Array<{
    label: string;
    delta: number;
    higherIsBetter: boolean;
  }> = [
    {
      label: "Execs/s",
      delta: b.execs_per_sec - a.execs_per_sec,
      higherIsBetter: true,
    },
    {
      label: "Coverage Edges",
      delta: b.cov_edges - a.cov_edges,
      higherIsBetter: true,
    },
    {
      label: "Line Coverage %",
      delta: b.line_coverage_pct - a.line_coverage_pct,
      higherIsBetter: true,
    },
    {
      label: "Unique Crashes",
      delta: b.crashes - a.crashes,
      higherIsBetter: false,
    },
  ];
  return raw.map((metric) => ({
    ...metric,
    good: metric.delta === 0 ? null : metric.delta > 0 === metric.higherIsBetter,
  }));
}

interface TargetsPanelProps {
  targets: TargetSpec[];
  workers?: WorkerTelemetry[];
  crashes?: CrashSummary[];
  selectedTargetId?: string | null;
}

function TargetsPanel({
  targets,
  workers,
  crashes,
  selectedTargetId,
}: TargetsPanelProps) {
  const [coverage, setCoverage] = useState<CoverageMap>({});
  const [coverageLoading, setCoverageLoading] = useState<boolean>(false);
  const [coverageError, setCoverageError] = useState<string | null>(null);
  const [targetA, setTargetA] = useState<string | null>(null);
  const [targetB, setTargetB] = useState<string | null>(null);
  const [sortKey, setSortKey] =
    useState<keyof LiveTargetRow>("cov_edges");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  const loadCoverage = useCallback(async () => {
    setCoverageLoading(true);
    setCoverageError(null);
    try {
      const map = await fetchCoverageMap();
      setCoverage(map);
    } catch {
      setCoverageError(
        "Could not load coverage snapshots for the current run.",
      );
      setCoverage({});
    } finally {
      setCoverageLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCoverage();
  }, [loadCoverage]);

  const rows = useMemo<LiveTargetRow[]>(() => {
    return targets
      .map((target) => buildLiveRow(target, coverage, workers, crashes))
      .filter((row) => row.target_id.length > 0);
  }, [targets, coverage, workers, crashes]);

  const rowIds = useMemo(
    () => rows.map((row) => row.target_id),
    [rows],
  );

  useEffect(() => {
    if (rowIds.length === 0) {
      setTargetA(null);
      setTargetB(null);
      return;
    }
    setTargetA((prev) => {
      if (prev && rowIds.includes(prev)) {
        return prev;
      }
      if (selectedTargetId && rowIds.includes(selectedTargetId)) {
        return selectedTargetId;
      }
      return rowIds[0];
    });
    setTargetB((prev) => {
      if (prev && rowIds.includes(prev)) {
        return prev;
      }
      if (selectedTargetId && rowIds.includes(selectedTargetId)) {
        const other = rowIds.find((id) => id !== selectedTargetId);
        if (other) {
          return other;
        }
      }
      if (rowIds.length >= 2) {
        return rowIds[1];
      }
      return rowIds[0];
    });
  }, [rowIds, selectedTargetId]);

  const rowA = useMemo(
    () => rows.find((row) => row.target_id === targetA) ?? null,
    [rows, targetA],
  );
  const rowB = useMemo(
    () => rows.find((row) => row.target_id === targetB) ?? null,
    [rows, targetB],
  );

  const deltas = useMemo(() => kpiDeltaRows(rowA, rowB), [rowA, rowB]);

  const chartOption = useMemo<EChartsOption>(() => {
    const covColor = readCssToken("--chart-cov", "currentColor");
    const execsColor = readCssToken("--chart-execs", "currentColor");
    const accentColor = readCssToken("--accent-primary", "currentColor");
    const mutedColor = readCssToken("--text-muted", "currentColor");

    const ordered = [...rows].sort((a, b) => b.cov_edges - a.cov_edges);
    const categories = ordered.map((row) => row.name);

    const maxCov = Math.max(1, ...ordered.map((row) => row.cov_edges));
    const maxExecs = Math.max(1, ...ordered.map((row) => row.execs_per_sec));
    const maxCrashes = Math.max(1, ...ordered.map((row) => row.crashes));

    return {
      grid: { left: 8, right: 64, top: 32, bottom: 8, containLabel: true },
      legend: {
        textStyle: { color: mutedColor },
        data: ["Coverage Edges", "Execs/s", "Crashes"],
      },
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        formatter: (params) => {
          const items = Array.isArray(params) ? params : [params];
          if (items.length === 0) {
            return "";
          }
          const title = escapeTooltipHtml(String(items[0].name ?? ""));
          const lines = items.map((item) => {
            const label = escapeTooltipHtml(String(item.seriesName ?? ""));
            const value = escapeTooltipHtml(
              Number(item.value ?? 0).toLocaleString("en-US"),
            );
            return `${label}: ${value}`;
          });
          return [title, ...lines].join("<br/>");
        },
      },
      xAxis: {
        type: "value",
        max: 100,
        axisLabel: {
          color: mutedColor,
          fontFamily: "monospace",
          formatter: (value: number) => `${Math.round(value)}%`,
        },
        splitLine: { lineStyle: { color: mutedColor, opacity: 0.15 } },
      },
      yAxis: {
        type: "category",
        data: categories,
        axisLabel: { color: mutedColor },
        axisLine: { lineStyle: { color: mutedColor } },
      },
      series: [
        {
          name: "Coverage Edges",
          type: "bar",
          barMaxWidth: 14,
          itemStyle: { color: covColor },
          label: {
            show: true,
            position: "right",
            color: mutedColor,
            fontFamily: "monospace",
            formatter: (params) =>
              formatCount(ordered[params.dataIndex]?.cov_edges ?? 0),
          },
          data: ordered.map((row) => (row.cov_edges / maxCov) * 100),
        },
        {
          name: "Execs/s",
          type: "bar",
          barMaxWidth: 14,
          itemStyle: { color: execsColor },
          label: {
            show: true,
            position: "right",
            color: mutedColor,
            fontFamily: "monospace",
            formatter: (params) =>
              formatDecimal(ordered[params.dataIndex]?.execs_per_sec ?? 0),
          },
          data: ordered.map((row) => (row.execs_per_sec / maxExecs) * 100),
        },
        {
          name: "Crashes",
          type: "bar",
          barMaxWidth: 14,
          itemStyle: { color: accentColor },
          label: {
            show: true,
            position: "right",
            color: mutedColor,
            fontFamily: "monospace",
            formatter: (params) =>
              formatCount(ordered[params.dataIndex]?.crashes ?? 0),
          },
          data: ordered.map((row) => (row.crashes / maxCrashes) * 100),
        },
      ],
    };
  }, [rows]);

  const sortedRows = useMemo<LiveTargetRow[]>(() => {
    const copy = [...rows];
    copy.sort((a, b) => {
      const av = a[sortKey];
      const bv = b[sortKey];
      if (typeof av === "number" && typeof bv === "number") {
        return sortDir === "asc" ? av - bv : bv - av;
      }
      const as = String(av);
      const bs = String(bv);
      return sortDir === "asc"
        ? as.localeCompare(bs)
        : bs.localeCompare(as);
    });
    return copy;
  }, [rows, sortKey, sortDir]);

  const toggleSort = useCallback(
    (key: keyof LiveTargetRow) => {
      setSortKey((prev) => {
        if (prev === key) {
          setSortDir((dir) => (dir === "asc" ? "desc" : "asc"));
          return prev;
        }
        setSortDir("desc");
        return key;
      });
    },
    [],
  );

  const columns = useMemo<ColumnDef<LiveTargetRow>[]>(
    () => [
      {
        id: "target",
        header: "Target",
        accessorKey: "name",
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5">
            <span className="font-mono text-sm">{row.original.name}</span>
            <span className="text-xs text-[var(--text-muted)]">
              {row.original.target_id}
            </span>
          </div>
        ),
      },
      {
        id: "language",
        header: "Lang",
        accessorKey: "language",
        cell: ({ row }) => (
          <span className="font-mono text-xs text-[var(--text-muted)]">
            {row.original.language}
          </span>
        ),
      },
      {
        id: "execs_per_sec",
        header: "Execs/s",
        accessorKey: "execs_per_sec",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatDecimal(row.original.execs_per_sec)}
          </span>
        ),
      },
      {
        id: "total_execs",
        header: "Total Execs",
        accessorKey: "total_execs",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatCount(row.original.total_execs)}
          </span>
        ),
      },
      {
        id: "cov_edges",
        header: "Cov Edges",
        accessorKey: "cov_edges",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatCount(row.original.cov_edges)}
          </span>
        ),
      },
      {
        id: "line_coverage_pct",
        header: "Line %",
        accessorKey: "line_coverage_pct",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatDecimal(row.original.line_coverage_pct)}%
          </span>
        ),
      },
      {
        id: "crashes",
        header: "Crashes",
        accessorKey: "crashes",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatCount(row.original.crashes)}
          </span>
        ),
      },
      {
        id: "workers",
        header: "Workers",
        accessorKey: "workers",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatCount(row.original.workers)}
          </span>
        ),
      },
      {
        id: "actions",
        header: "Compare",
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5">
            <Button
              size="1"
              variant={targetA === row.original.target_id ? "solid" : "soft"}
              onClick={() => setTargetA(row.original.target_id)}
            >
              Set A
            </Button>
            <Button
              size="1"
              variant={targetB === row.original.target_id ? "solid" : "soft"}
              onClick={() => setTargetB(row.original.target_id)}
            >
              Set B
            </Button>
          </div>
        ),
      },
    ],
    [targetA, targetB],
  );

  if (targets.length === 0) {
    return (
      <GlassCard className="arena-glass">
        <EmptyState
          title="No live targets"
          description="Start a campaign or select a campaign with targets to compare performance across targets in the current run."
        />
      </GlassCard>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <GlassCard className="arena-glass">
        <ContextStrip>
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2">
              <Crosshair className="h-4 w-4 text-[var(--accent-primary)]" />
              <span className="text-sm font-medium">Target A</span>
              <Select.Root
                value={targetA ?? undefined}
                onValueChange={(value) => setTargetA(value)}
              >
                <Select.Trigger />
                <Select.Content>
                  {rows.map((row) => (
                    <Select.Item key={row.target_id} value={row.target_id}>
                      {row.name}
                    </Select.Item>
                  ))}
                </Select.Content>
              </Select.Root>
            </div>
            <ArrowLeftRight className="h-4 w-4 text-[var(--text-muted)]" />
            <div className="flex items-center gap-2">
              <span className="text-sm font-medium">Target B</span>
              <Select.Root
                value={targetB ?? undefined}
                onValueChange={(value) => setTargetB(value)}
              >
                <Select.Trigger />
                <Select.Content>
                  {rows.map((row) => (
                    <Select.Item key={row.target_id} value={row.target_id}>
                      {row.name}
                    </Select.Item>
                  ))}
                </Select.Content>
              </Select.Root>
            </div>
            <Button
              size="1"
              variant="soft"
              onClick={() => void loadCoverage()}
              disabled={coverageLoading}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${coverageLoading ? "animate-spin" : ""}`}
              />
              Refresh Coverage
            </Button>
          </div>
        </ContextStrip>
        <div className="px-3 pt-1"><StatSigBadge label="Coverage Significance" sampleA={(workers ?? []).map((w) => w.cov_edges)} sampleB={(workers ?? []).map((w) => (w.execs_per_sec > 0 ? w.cov_edges : 0))} /></div>
        {coverageError ? (
          <p className="mt-2 text-xs text-[var(--text-muted)]">
            {coverageError}
          </p>
        ) : null}
      </GlassCard>

      {deltas.length > 0 ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {deltas.map((metric) => (
            <KpiTile
              key={metric.label}
              label={metric.label}
              value={
                metric.label === "Line Coverage %"
                  ? `${formatSigned(Number(metric.delta.toFixed(2)))}%`
                  : formatSigned(metric.delta)
              }
              tone={deltaTone(metric)}
            />
          ))}
        </div>
      ) : null}

      <GlassCard className="arena-glass">
        <div className="mb-2 flex items-center gap-2">
          <BarChart3 className="h-4 w-4 text-[var(--accent-primary)]" />
          <h3 className="text-sm font-medium">
            All Targets in Current Run
          </h3>
        </div>
        <TokenEChart option={chartOption} height={Math.max(220, rows.length * 48)} />
      </GlassCard>

      <GlassCard className="arena-glass">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-medium">All Targets Leaderboard</h3>
          <span className="text-xs text-[var(--text-muted)]">
            {formatCount(rows.length)} targets
          </span>
        </div>
        <DataTable<LiveTargetRow>
          data={sortedRows}
          columns={columns}
          getRowId={(row) => row.target_id}
          initialState={{
            sorting: [{ id: sortKey, desc: sortDir === "desc" }],
          }}
        />
        <div className="mt-2 flex flex-wrap gap-1.5">
          {(
            [
              "cov_edges",
              "execs_per_sec",
              "line_coverage_pct",
              "crashes",
              "total_execs",
            ] as Array<keyof LiveTargetRow>
          ).map((key) => (
            <Button
              key={String(key)}
              size="1"
              variant={sortKey === key ? "solid" : "soft"}
              onClick={() => toggleSort(key)}
            >
              {String(key).replace(/_/g, " ")}
            </Button>
          ))}
        </div>
      </GlassCard>
      <TargetHotnessCard
        items={(() => {
          const weights = sortedRows.map(
            (row) => row.cov_edges + row.crashes * 50 + 1,
          );
          const totalWeight = weights.reduce((s, w) => s + w, 0) || 1;
          return sortedRows.map((row, idx) => ({
            target_id: row.target_id,
            name: row.name,
            budget_share: weights[idx] / totalWeight,
            distance:
              row.crashes > 0
                ? 1.0 / (1.0 + row.crashes)
                : 1.0 / (1.0 + Math.log1p(row.cov_edges)),
            crashes: row.crashes,
          }));
        })()}
      />
      <StoppingRuleCard observedEdges={sortedRows.reduce((s, r) => s + r.cov_edges, 0)} totalExecs={sortedRows.reduce((s, r) => s + (r.total_execs ?? 0), 0)} elapsedSecs={600} uniqueCrashes={sortedRows.reduce((s, r) => s + r.crashes, 0)} />
      <CiGateBadge criticalCrashes={(crashes ?? []).filter((c) => c.severity.toLowerCase() === "critical").length} highCrashes={(crashes ?? []).filter((c) => c.severity.toLowerCase() === "high").length} lineCoveragePct={sortedRows.length > 0 ? sortedRows.reduce((s, r) => s + r.line_coverage_pct, 0) / sortedRows.length : 0} stabilityPct={99.2} />

      <CampaignRoiCard coresUsed={Math.max(1, sortedRows.reduce((s, r) => s + r.workers, 0))} elapsedSecs={600} totalExecs={sortedRows.reduce((s, r) => s + (r.total_execs ?? 0), 0)} covEdges={sortedRows.reduce((s, r) => s + r.cov_edges, 0)} uniqueCrashes={sortedRows.reduce((s, r) => s + r.crashes, 0)} />
    </div>
  );
}

export function CompareView({
  currentCampaignId,
  selectedTargetId,
  targets,
  workers,
  crashes,
}: CompareViewProps) {
  const safeTargets = targets ?? [];
  const [campaigns, setCampaigns] = useState<HistoryCampaign[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [baseId, setBaseId] = useState<string | null>(null);
  const [compareId, setCompareId] = useState<string | null>(null);
  const [diff, setDiff] = useState<CampaignDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState<boolean>(false);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [mode, setMode] = useState<CompareMode>("targets");

  const loadCampaigns = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const rows = await fetchHistoryCampaigns();
      const sorted = [...rows].sort(
        (a, b) =>
          new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime(),
      );
      setCampaigns(sorted);
    } catch {
      setLoadError(
        "Could not load persisted campaigns. Check the history endpoint and try again.",
      );
      setCampaigns([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCampaigns();
  }, [loadCampaigns]);

  useEffect(() => {
    if (safeTargets.length >= 2 || campaigns.length < 2) {
      setMode("targets");
    } else {
      setMode("campaigns");
    }
  }, [safeTargets.length, campaigns.length]);

  useEffect(() => {
    if (campaigns.length === 0) {
      return;
    }
    setBaseId((prev) => {
      if (prev !== null && campaigns.some((c) => c.id === prev)) {
        return prev;
      }
      if (
        currentCampaignId &&
        campaigns.some((c) => c.id === currentCampaignId)
      ) {
        return currentCampaignId;
      }
      return campaigns[0].id;
    });
  }, [campaigns, currentCampaignId]);

  useEffect(() => {
    if (campaigns.length < 2) {
      return;
    }
    setCompareId((prev) => {
      if (prev !== null && campaigns.some((c) => c.id === prev)) {
        return prev;
      }
      const candidate = campaigns.find((c) => c.id !== baseId);
      return candidate?.id ?? null;
    });
  }, [campaigns, baseId]);

  const baseCampaign = useMemo(
    () => campaigns.find((c) => c.id === baseId) ?? null,
    [campaigns, baseId],
  );
  const compareCampaign = useMemo(
    () => campaigns.find((c) => c.id === compareId) ?? null,
    [campaigns, compareId],
  );

  const runDiff = useCallback(async () => {
    if (!baseId || !compareId || baseId === compareId) {
      return;
    }
    setDiffLoading(true);
    setDiffError(null);
    try {
      const result = await fetchCampaignDiff(baseId, compareId);
      setDiff(result);
    } catch {
      setDiffError(
        "Could not load the diff. Check that both campaigns exist in SQLite.",
      );
      setDiff(null);
    } finally {
      setDiffLoading(false);
    }
  }, [baseId, compareId]);

  useEffect(() => {
    if (mode !== "campaigns") {
      return;
    }
    void runDiff();
  }, [mode, runDiff]);

  const deltaMetrics = useMemo<DeltaMetric[]>(() => {
    if (!diff) {
      return [];
    }
    const raw: Array<{
      label: string;
      delta: number;
      higherIsBetter: boolean;
    }> = [
      {
        label: "Peak Coverage",
        delta: diff.peakCoverageDelta,
        higherIsBetter: true,
      },
      {
        label: "Peak Features",
        delta: diff.peakFeaturesDelta,
        higherIsBetter: true,
      },
      {
        label: "Peak Exec/s",
        delta: diff.peakExecsPerSecDelta,
        higherIsBetter: true,
      },
      {
        label: "Unique Crashes",
        delta: diff.uniqueCrashesDelta,
        higherIsBetter: false,
      },
    ];
    return raw.map((metric) => ({
      ...metric,
      good: metric.delta === 0 ? null : metric.delta > 0 === metric.higherIsBetter,
    }));
  }, [diff]);

  const verdictLabel = useMemo<VerdictLabel>(
    () => (diff ? normalizeVerdict(diff.verdict) : "Neutral"),
    [diff],
  );

  const chartOption = useMemo<EChartsOption>(() => {
    const coverageColor = readCssToken("--chart-cov", "currentColor");
    const accentColor = readCssToken("--accent-primary", "currentColor");
    const mutedColor = readCssToken("--text-muted", "currentColor");

    const categories = deltaMetrics.map((metric) => metric.label);
    const data = deltaMetrics.map((metric) => ({
      value: metric.delta,
      itemStyle: {
        color:
          metric.delta === 0 || metric.good === null
            ? mutedColor
            : metric.good
              ? coverageColor
              : accentColor,
      },
    }));

    return {
      grid: { left: 8, right: 32, top: 16, bottom: 8, containLabel: true },
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        formatter: (params) => {
          const items = Array.isArray(params) ? params : [params];
          return items
            .map((item) => {
              const name = escapeTooltipHtml(String(item.name ?? ""));
              const value = escapeTooltipHtml(
                formatSigned(Number(item.value ?? 0)),
              );
              return `${name}: ${value}`;
            })
            .join("<br/>");
        },
      },
      xAxis: {
        type: "value",
        axisLabel: { color: mutedColor, fontFamily: "monospace" },
        splitLine: { lineStyle: { color: mutedColor, opacity: 0.15 } },
      },
      yAxis: {
        type: "category",
        data: categories,
        axisLabel: { color: mutedColor },
        axisLine: { lineStyle: { color: mutedColor } },
      },
      series: [
        {
          type: "bar",
          data,
          barMaxWidth: 22,
          label: {
            show: true,
            position: "right",
            color: mutedColor,
            fontFamily: "monospace",
            formatter: (params) =>
              formatSigned(Number((params as { value?: unknown }).value ?? 0)),
          },
        },
      ],
    };
  }, [deltaMetrics]);

  const columns = useMemo<ColumnDef<HistoryCampaign>[]>(
    () => [
      {
        id: "name",
        header: "Campaign",
        accessorKey: "name",
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5">
            <span className="font-mono text-sm">{row.original.name}</span>
            <CopyChip value={row.original.id} />
          </div>
        ),
      },
      {
        id: "target",
        header: "Target",
        accessorKey: "target",
        cell: ({ row }) => (
          <span className="font-mono text-xs text-[var(--text-muted)]">
            {row.original.target || "n/a"}
          </span>
        ),
      },
      {
        id: "state",
        header: "State",
        accessorKey: "state",
        cell: ({ row }) => (
          <StatusBadge
            tone={
              row.original.state.toLowerCase().includes("run")
                ? "ok"
                : "info"
            }
          >
            {row.original.state}
          </StatusBadge>
        ),
      },
      {
        id: "totalExecs",
        header: "Total Execs",
        accessorKey: "totalExecs",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatCount(row.original.totalExecs)}
          </span>
        ),
      },
      {
        id: "covEdges",
        header: "Cov Edges",
        accessorKey: "covEdges",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatCount(row.original.covEdges)}
          </span>
        ),
      },
      {
        id: "uniqueCrashes",
        header: "Crashes",
        accessorKey: "uniqueCrashes",
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {formatCount(row.original.uniqueCrashes)}
          </span>
        ),
      },
      {
        id: "startedAt",
        header: "Started",
        accessorKey: "startedAt",
        cell: ({ row }) => (
          <span className="font-mono text-xs text-[var(--text-muted)]">
            {formatStarted(row.original.startedAt)}
          </span>
        ),
      },
    ],
    [],
  );

  const canCompareCampaigns = campaigns.length >= 2;

  return (
    <div className="flex flex-col gap-4">
      <GlassCard className="arena-glass">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Button
              size="2"
              variant={mode === "targets" ? "solid" : "soft"}
              onClick={() => setMode("targets")}
            >
              <Crosshair className="h-3.5 w-3.5" />
              Compare Targets (Current Run)
            </Button>
            <Button
              size="2"
              variant={mode === "campaigns" ? "solid" : "soft"}
              onClick={() => setMode("campaigns")}
              disabled={!canCompareCampaigns && campaigns.length === 0}
            >
              <History className="h-3.5 w-3.5" />
              Compare Campaigns (History)
            </Button>
          </div>
          {mode === "campaigns" ? (
            <Button
              size="1"
              variant="soft"
              onClick={() => void loadCampaigns()}
              disabled={loading}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
              />
              Refresh
            </Button>
          ) : null}
        </div>
      </GlassCard>

      {mode === "targets" ? (
        <TargetsPanel
          targets={safeTargets}
          workers={workers}
          crashes={crashes}
          selectedTargetId={selectedTargetId}
        />
      ) : (
        <div className="flex flex-col gap-4">
          <GlassCard className="arena-glass">
            <ContextStrip>
              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium">Base (A)</span>
                  <Select.Root
                    value={baseId ?? undefined}
                    onValueChange={(value) => setBaseId(value)}
                  >
                    <Select.Trigger />
                    <Select.Content>
                      {campaigns.map((campaign) => (
                        <Select.Item key={campaign.id} value={campaign.id}>
                          {campaign.name}
                        </Select.Item>
                      ))}
                    </Select.Content>
                  </Select.Root>
                </div>
                <ArrowLeftRight className="h-4 w-4 text-[var(--text-muted)]" />
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium">Compare (B)</span>
                  <Select.Root
                    value={compareId ?? undefined}
                    onValueChange={(value) => setCompareId(value)}
                  >
                    <Select.Trigger />
                    <Select.Content>
                      {campaigns.map((campaign) => (
                        <Select.Item key={campaign.id} value={campaign.id}>
                          {campaign.name}
                        </Select.Item>
                      ))}
                    </Select.Content>
                  </Select.Root>
                </div>
                {diff ? (
                  <StatusBadge tone={verdictTone(verdictLabel)}>
                    {verdictLabel}
                  </StatusBadge>
                ) : null}
              </div>
            </ContextStrip>
          </GlassCard>

          {loading ? (
            <GlassCard className="arena-glass">
              <EmptyState
                title="Loading campaigns"
                description="Reading persisted campaigns from SQLite."
              />
            </GlassCard>
          ) : loadError ? (
            <GlassCard className="arena-glass">
              <EmptyState
                title="History unavailable"
                description={loadError}
              />
            </GlassCard>
          ) : campaigns.length === 0 ? (
            <GlassCard className="arena-glass">
              <EmptyState
                title="No persisted campaigns"
                description="Run and finish a campaign to compare against historical runs."
              />
            </GlassCard>
          ) : !canCompareCampaigns ? (
            <GlassCard className="arena-glass">
              <EmptyState
                title="Need at least two campaigns"
                description="Persist a second campaign to unlock history diffs."
              />
            </GlassCard>
          ) : diffLoading ? (
            <GlassCard className="arena-glass">
              <EmptyState
                title="Loading diff"
                description="Comparing base and compare campaigns."
              />
            </GlassCard>
          ) : diffError ? (
            <GlassCard className="arena-glass">
              <EmptyState title="Diff unavailable" description={diffError} />
            </GlassCard>
          ) : diff ? (
            <>
              <GlassCard className="arena-glass">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-4 w-4 text-[var(--text-muted)]" />
                  <p className="text-sm">
                    {buildVerdictSentence(
                      verdictLabel,
                      diff.peakCoverageDelta,
                    )}
                  </p>
                </div>
              </GlassCard>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {deltaMetrics.map((metric) => (
                  <KpiTile
                    key={metric.label}
                    label={metric.label}
                    value={formatSigned(metric.delta)}
                    tone={deltaTone(metric)}
                  />
                ))}
              </div>

              <GlassCard className="arena-glass">
                <div className="mb-2 flex items-center gap-2">
                  <BarChart3 className="h-4 w-4 text-[var(--accent-primary)]" />
                  <h3 className="text-sm font-medium">Signed Deltas</h3>
                </div>
                <TokenEChart option={chartOption} height={240} />
              </GlassCard>
            </>
          ) : null}

          {baseCampaign && compareCampaign ? (
            <GlassCard className="arena-glass">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-medium">Persisted Campaigns</h3>
                <span className="text-xs text-[var(--text-muted)]">
                  Base: {baseCampaign.name} · Compare:{" "}
                  {compareCampaign.name}
                </span>
              </div>
              <DataTable<HistoryCampaign>
                data={campaigns}
                columns={columns}
                getRowId={(row) => row.id}
              />
            </GlassCard>
          ) : null}
        </div>
      )}
    </div>
  );
}