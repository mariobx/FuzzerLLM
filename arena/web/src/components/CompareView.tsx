import { useCallback, useEffect, useMemo, useState } from "react";
import { Button, Select } from "@radix-ui/themes";
import { AlertTriangle, ArrowLeftRight, RefreshCw } from "lucide-react";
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
import {
  TokenEChart,
  escapeTooltipHtml,
  readCssToken,
} from "./charts/TokenEChart";
import {
  fetchCampaignDiff as apiFetchCampaignDiff,
  fetchHistoryCampaigns as apiFetchHistoryCampaigns,
} from "../lib/api";

export interface CompareViewProps {
  currentCampaignId?: string | null;
}

interface HistoryCampaign {
  id: string;
  name: string;
  target: string;
  totalExecs: number;
  covEdges: number;
  uniqueCrashes: number;
  startedAt: string;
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
    covEdges:
      pickNumber(raw, ["peak_cov_edges", "cov_edges", "covEdges"]) ?? 0,
    uniqueCrashes:
      pickNumber(raw, ["unique_crashes", "uniqueCrashes"]) ?? 0,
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
      pickNumber(raw, [
        "peak_cov_delta",
        "cov_delta",
        "peakCoverageDelta",
      ]) ?? 0,
    peakFeaturesDelta:
      pickNumber(raw, [
        "peak_features_delta",
        "features_delta",
        "peakFeaturesDelta",
      ]) ?? 0,
    peakExecsPerSecDelta:
      pickNumber(raw, [
        "execs_per_sec_delta",
        "peakExecsPerSecDelta",
      ]) ?? 0,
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

function formatSigned(value: number): string {
  const sign = value > 0 ? "+" : value < 0 ? "-" : "";
  return `${sign}${Math.abs(value).toLocaleString("en-US")}`;
}

function formatCount(value: number): string {
  return value.toLocaleString("en-US");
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

export function CompareView({ currentCampaignId }: CompareViewProps) {
  const [campaigns, setCampaigns] = useState<HistoryCampaign[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [baseId, setBaseId] = useState<string | null>(null);
  const [compareId, setCompareId] = useState<string | null>(null);
  const [diff, setDiff] = useState<CampaignDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState<boolean>(false);
  const [diffError, setDiffError] = useState<string | null>(null);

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
      good:
        metric.delta === 0
          ? null
          : metric.delta > 0 === metric.higherIsBetter,
    }));
  }, [diff]);

  const verdictLabel = useMemo<VerdictLabel>(
    () => (diff ? normalizeVerdict(diff.verdict) : "Neutral"),
    [diff],
  );

  const chartOption = useMemo<EChartsOption>(() => {
    const coverageColor = readCssToken("--data-coverage", "currentColor");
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
              formatSigned(Number(params.value ?? 0)),
          },
        },
      ],
    };
  }, [deltaMetrics]);

  const columns = useMemo<ColumnDef<HistoryCampaign, unknown>[]>(
    () => [
      {
        accessorKey: "id",
        header: "Campaign ID",
        cell: ({ row }) => (
          <CopyChip value={row.original.id} displayValue={row.original.id} />
        ),
      },
      {
        accessorKey: "name",
        header: "Name",
        cell: ({ row }) => (
          <span className="text-[var(--text-primary)]">
            {row.original.name}
          </span>
        ),
      },
      {
        accessorKey: "target",
        header: "Target",
        cell: ({ row }) => (
          <span className="font-mono-num text-[var(--text-secondary)]">
            {row.original.target}
          </span>
        ),
      },
      {
        accessorKey: "totalExecs",
        header: "Total Execs",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums">
            {formatCount(row.original.totalExecs)}
          </span>
        ),
      },
      {
        accessorKey: "covEdges",
        header: "Cov Edges",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums">
            {formatCount(row.original.covEdges)}
          </span>
        ),
      },
      {
        accessorKey: "uniqueCrashes",
        header: "Unique Crashes",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums">
            {formatCount(row.original.uniqueCrashes)}
          </span>
        ),
      },
      {
        accessorKey: "startedAt",
        header: "Started",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-secondary)]">
            {formatStarted(row.original.startedAt)}
          </span>
        ),
      },
      {
        id: "actions",
        header: "Assign",
        enableSorting: false,
        cell: ({ row }) => {
          const campaign = row.original;
          const isBase = campaign.id === baseId;
          const isCompare = campaign.id === compareId;
          return (
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={(event) => {
                  event.stopPropagation();
                  setBaseId(campaign.id);
                }}
                aria-pressed={isBase}
                className={[
                  "inline-flex h-6 items-center rounded-md border px-2 font-mono text-[11px] leading-4 transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
                  isBase
                    ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                    : "border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]",
                ].join(" ")}
              >
                Set A
              </button>
              <button
                type="button"
                onClick={(event) => {
                  event.stopPropagation();
                  setCompareId(campaign.id);
                }}
                aria-pressed={isCompare}
                className={[
                  "inline-flex h-6 items-center rounded-md border px-2 font-mono text-[11px] leading-4 transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
                  isCompare
                    ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                    : "border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]",
                ].join(" ")}
              >
                Set B
              </button>
            </div>
          );
        },
      },
    ],
    [baseId, compareId],
  );

  const canCompare =
    baseId !== null &&
    compareId !== null &&
    baseId !== compareId &&
    !diffLoading;

  const hasEnoughCampaigns = campaigns.length >= 2;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <ContextStrip tabId="compare" />
      <div className="flex flex-col gap-3 p-3">
        <GlassCard
          title="Campaign selectors"
          subtitle="Pick two persisted campaigns and diff coverage and throughput."
          action={
            <Button
              variant="outline"
              size="1"
              onClick={() => {
                void loadCampaigns();
              }}
              disabled={loading}
            >
              <RefreshCw
                size={13}
                strokeWidth={1.8}
                aria-hidden="true"
                className={loading ? "animate-spin motion-reduce:animate-none" : undefined}
              />
              Refresh Campaigns
            </Button>
          }
        >
          {loading ? (
            <p className="text-[12px] leading-5 text-[var(--text-muted)]">
              Loading persisted campaigns.
            </p>
          ) : loadError ? (
            <div className="flex items-start gap-2 rounded-md border border-[var(--status-err)] px-3 py-2 text-[12px] leading-5 text-[var(--status-err)]">
              <AlertTriangle
                size={14}
                strokeWidth={1.8}
                aria-hidden="true"
                className="mt-0.5 shrink-0"
              />
              <span>{loadError}</span>
            </div>
          ) : !hasEnoughCampaigns ? (
            <EmptyState
              icon={<ArrowLeftRight aria-hidden="true" />}
              title="Need two campaigns to compare"
              description="At least two persisted campaigns are needed to diff coverage and throughput. Run another campaign, then refresh."
            />
          ) : (
            <div className="flex flex-col gap-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <label
                    htmlFor="compare-base-select"
                    className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]"
                  >
                    Base Campaign (A)
                  </label>
                  <Select.Root
                    value={baseId ?? undefined}
                    onValueChange={(value) => setBaseId(value)}
                  >
                    <Select.Trigger
                      id="compare-base-select"
                      placeholder="Select base campaign"
                      className="w-full"
                    />
                    <Select.Content>
                      {campaigns.map((campaign) => (
                        <Select.Item key={campaign.id} value={campaign.id}>
                          {campaign.name}
                        </Select.Item>
                      ))}
                    </Select.Content>
                  </Select.Root>
                </div>
                <div className="flex flex-col gap-1.5">
                  <label
                    htmlFor="compare-target-select"
                    className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]"
                  >
                    Compare Campaign (B)
                  </label>
                  <Select.Root
                    value={compareId ?? undefined}
                    onValueChange={(value) => setCompareId(value)}
                  >
                    <Select.Trigger
                      id="compare-target-select"
                      placeholder="Select compare campaign"
                      className="w-full"
                    />
                    <Select.Content>
                      {campaigns.map((campaign) => (
                        <Select.Item key={campaign.id} value={campaign.id}>
                          {campaign.name}
                        </Select.Item>
                      ))}
                    </Select.Content>
                  </Select.Root>
                </div>
              </div>

              {baseId !== null && compareId !== null && baseId === compareId ? (
                <div className="flex items-start gap-2 rounded-md border border-[var(--status-warn)] px-3 py-2 text-[12px] leading-5 text-[var(--status-warn)]">
                  <AlertTriangle
                    size={14}
                    strokeWidth={1.8}
                    aria-hidden="true"
                    className="mt-0.5 shrink-0"
                  />
                  <span>
                    Base and compare point at the same campaign. Pick two
                    distinct campaigns to run a diff.
                  </span>
                </div>
              ) : null}

              <div className="flex items-center gap-2">
                <Button
                  variant="solid"
                  size="2"
                  onClick={() => {
                    void runDiff();
                  }}
                  disabled={!canCompare}
                >
                  <ArrowLeftRight
                    size={14}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                  {diffLoading ? "Comparing" : "Compare Campaigns"}
                </Button>
                {diffError ? (
                  <span className="text-[12px] leading-5 text-[var(--status-err)]">
                    {diffError}
                  </span>
                ) : null}
              </div>
            </div>
          )}
        </GlassCard>

        {diff ? (
          <>
            <GlassCard
              title="Diff verdict"
              subtitle={
                baseCampaign && compareCampaign
                  ? `${baseCampaign.name} (A) vs ${compareCampaign.name} (B)`
                  : undefined
              }
            >
              <div className="flex flex-wrap items-center gap-3">
                <StatusBadge tone={verdictTone(verdictLabel)}>
                  {verdictLabel}
                </StatusBadge>
                <p className="min-w-0 flex-1 text-[12px] leading-5 text-[var(--text-secondary)]">
                  {buildVerdictSentence(
                    verdictLabel,
                    diff.peakCoverageDelta,
                  )}
                </p>
              </div>
            </GlassCard>

            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              {deltaMetrics.map((metric) => (
                <KpiTile
                  key={metric.label}
                  label={`${metric.label} Delta`}
                  value={formatSigned(metric.delta)}
                  tone={deltaTone(metric)}
                  sublabel="Compare B vs Base A"
                />
              ))}
            </div>

            <GlassCard
              title="Metric deltas"
              subtitle="Signed change from base campaign to compare campaign."
            >
              <TokenEChart option={chartOption} height={260} />
            </GlassCard>
          </>
        ) : null}

        <GlassCard
          title="Persisted campaigns"
          subtitle="All campaigns stored in SQLite, newest first."
        >
          <DataTable<HistoryCampaign>
            data={campaigns}
            columns={columns}
            getRowId={(row) => row.id}
            selectedRowId={baseId}
            onRowClick={(row) => setBaseId(row.id)}
            emptyTitle="No persisted campaigns"
            emptyDescription="Run a campaign to persist it to SQLite, then refresh this list."
            maxHeight="420px"
            initialSorting={[{ id: "startedAt", desc: true }]}
          />
        </GlassCard>
      </div>
    </div>
  );
}

export default CompareView;
