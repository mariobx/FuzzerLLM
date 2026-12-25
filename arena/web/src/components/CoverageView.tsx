import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Select } from "@radix-ui/themes";
import type { EChartsOption } from "echarts";
import {
  AlertTriangle,
  FileCode2,
  RefreshCw,
  Search,
  Sparkles,
} from "lucide-react";
import {
  ContextStrip,
  EmptyState,
  GlassCard,
  KpiTile,
  StatusBadge,
  TooltipHint,
} from "./primitives";
import {
  escapeTooltipHtml,
  readCssToken,
  TokenEChart,
} from "./charts/TokenEChart";
import { useWorkspace } from "../lib/workspaceContext";
import type { TargetSpec } from "../types/protocol";

interface CoverageLine {
  line: number;
  hits: number;
  covered: boolean;
  text?: string;
}

interface FileCoverage {
  file: string;
  executable_lines: number;
  covered_lines: number;
  blocker_count: number;
  lines?: CoverageLine[];
}

interface RawCoverageLine {
  line: number;
  hits?: number;
  covered?: boolean;
  is_covered?: boolean;
  text?: string;
}

interface RawCoverageFile {
  file: string;
  executable_lines: number;
  covered_lines: number;
  blocker_count?: number;
  lines?: RawCoverageLine[];
}

interface CoverageBlocker {
  file: string;
  line?: number;
  start_line?: number;
  blocker_kind?: string;
  function_name?: string;
  priority_score?: number;
}

export interface CoverageViewProps {
  targets: TargetSpec[];
  isReplay: boolean;
}

interface ChartTooltipEntry {
  axisValue?: string;
  name?: string;
  seriesName?: string;
  marker?: string;
  value?: number | string;
}

const COMPACT_FORMATTER = new Intl.NumberFormat("en-US", {
  notation: "compact",
  maximumFractionDigits: 1,
});

const FALLBACK_AXIS = "rgba(148, 163, 184, 0.55)";
const FALLBACK_COVERAGE = "rgba(48, 209, 88, 0.9)";
const FALLBACK_ACCENT = "rgba(255, 69, 58, 0.9)";
const FALLBACK_TEXT = "rgba(245, 245, 247, 0.72)";
const FALLBACK_GRID = "rgba(255, 255, 255, 0.08)";

const ACTION_BUTTON_CLASS =
  "inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)] disabled:cursor-not-allowed disabled:opacity-50";

const SEED_BUTTON_CLASS =
  "inline-flex items-center gap-1 rounded-md border border-[var(--accent-primary)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--accent-primary)] transition-colors hover:bg-[color-mix(in_srgb,var(--accent-primary)_14%,transparent)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]";

function joinClasses(
  ...values: Array<string | false | null | undefined>
): string {
  return values.filter(Boolean).join(" ");
}

function formatCompact(value: number): string {
  if (!Number.isFinite(value)) {
    return "0";
  }
  return COMPACT_FORMATTER.format(value);
}

function baseName(path: string): string {
  const index = path.lastIndexOf("/");
  return index >= 0 ? path.slice(index + 1) : path;
}

function coveragePercent(covered: number, total: number): number {
  if (total <= 0) {
    return 0;
  }
  return Math.min(100, (covered / total) * 100);
}

function blockerLineNumber(blocker: CoverageBlocker): number | undefined {
  return blocker.line ?? blocker.start_line;
}

function normalizeLine(raw: RawCoverageLine): CoverageLine {
  const hits = raw.hits ?? 0;
  return {
    line: raw.line,
    hits,
    covered: Boolean(raw.covered ?? raw.is_covered ?? hits > 0),
    text: raw.text,
  };
}

function normalizeFile(raw: RawCoverageFile): FileCoverage {
  return {
    file: raw.file,
    executable_lines: raw.executable_lines,
    covered_lines: raw.covered_lines,
    blocker_count: raw.blocker_count ?? 0,
    lines: raw.lines?.map(normalizeLine),
  };
}

function formatChartTooltip(params: unknown): string {
  const entries = (Array.isArray(params) ? params : [params]) as ChartTooltipEntry[];
  if (entries.length === 0) {
    return "";
  }

  const first = entries[0];
  const title = first?.axisValue ?? first?.name ?? "";

  const rows = entries
    .map((entry) => {
      const label = escapeTooltipHtml(String(entry.seriesName ?? ""));
      const raw = entry.value;
      const value =
        typeof raw === "number"
          ? formatCompact(raw)
          : escapeTooltipHtml(String(raw ?? ""));
      const marker = String(entry.marker ?? "");
      return `<div style="display:flex;gap:12px;justify-content:space-between;"><span>${marker}${label}</span><span>${value}</span></div>`;
    })
    .join("");

  return `<div style="font-size:11px;line-height:16px;"><div style="margin-bottom:4px;">${escapeTooltipHtml(
    String(title),
  )}</div>${rows}</div>`;
}

export function CoverageView({ targets, isReplay }: CoverageViewProps) {
  const {
    selectedTargetId,
    setSelectedTargetId,
    coverageJump,
    jumpToSynthesis,
    clearJumps,
  } = useWorkspace();

  const [activeTargetId, setActiveTargetId] = useState<string | null>(null);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [selectedLine, setSelectedLine] = useState<number | null>(null);
  const [highlightLine, setHighlightLine] = useState<number | null>(null);
  const [jumpNonce, setJumpNonce] = useState(0);
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [refreshMessage, setRefreshMessage] = useState<string | null>(null);
  const sourceRef = useRef<HTMLDivElement | null>(null);

  const activeTarget = useMemo(
    () => targets.find((target) => target.target_id === activeTargetId) ?? null,
    [targets, activeTargetId],
  );

  const report = activeTarget?.coverage ?? null;

  const files = useMemo<FileCoverage[]>(
    () =>
      ((report?.files as RawCoverageFile[] | undefined) ?? []).map(
        normalizeFile,
      ),
    [report],
  );

  const blockers = useMemo<CoverageBlocker[]>(
    () => report?.blockers ?? [],
    [report],
  );

  const totals = useMemo(() => {
    const executable = files.reduce(
      (sum, file) => sum + file.executable_lines,
      0,
    );
    const covered = files.reduce((sum, file) => sum + file.covered_lines, 0);
    return {
      executable: report?.total_executable_lines ?? executable,
      covered: report?.total_covered_lines ?? covered,
    };
  }, [files, report]);

  const staticReachable = report?.static_reachable_functions ?? totals.executable;
  const dynamicHit = report?.dynamically_hit_functions ?? totals.covered;
  const linePercent = coveragePercent(totals.covered, totals.executable);

  const sortedFiles = useMemo(() => {
    return [...files].sort((a, b) => {
      if (b.blocker_count !== a.blocker_count) {
        return b.blocker_count - a.blocker_count;
      }
      return (
        coveragePercent(a.covered_lines, a.executable_lines) -
        coveragePercent(b.covered_lines, b.executable_lines)
      );
    });
  }, [files]);

  const visibleFiles = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (needle.length === 0) {
      return sortedFiles;
    }
    return sortedFiles.filter(
      (file) =>
        file.file.toLowerCase().includes(needle) ||
        baseName(file.file).toLowerCase().includes(needle),
    );
  }, [sortedFiles, query]);

  const selectedFileRecord = useMemo(
    () => files.find((file) => file.file === selectedFile) ?? null,
    [files, selectedFile],
  );

  const lines = useMemo<CoverageLine[]>(
    () => selectedFileRecord?.lines ?? [],
    [selectedFileRecord],
  );

  const fileBlockers = useMemo(
    () =>
      selectedFile === null
        ? []
        : blockers.filter((blocker) => blocker.file === selectedFile),
    [blockers, selectedFile],
  );

  const rankedBlockers = useMemo(() => {
    const pool = fileBlockers.length > 0 ? fileBlockers : blockers;
    return [...pool].sort(
      (a, b) => (b.priority_score ?? 0) - (a.priority_score ?? 0),
    );
  }, [fileBlockers, blockers]);

  const blockersByLine = useMemo(() => {
    const map = new Map<number, CoverageBlocker[]>();
    for (const blocker of fileBlockers) {
      const lineNumber = blockerLineNumber(blocker);
      if (typeof lineNumber !== "number") {
        continue;
      }
      const bucket = map.get(lineNumber);
      if (bucket) {
        bucket.push(blocker);
      } else {
        map.set(lineNumber, [blocker]);
      }
    }
    return map;
  }, [fileBlockers]);

  const chartOption = useMemo<EChartsOption>(() => {
    const top = [...files]
      .sort((a, b) => b.executable_lines - a.executable_lines)
      .slice(0, 10);

    const axisColor = readCssToken("--border-strong", FALLBACK_AXIS);
    const coverageColor = readCssToken("--data-coverage", FALLBACK_COVERAGE);
    const accentColor = readCssToken("--accent-primary", FALLBACK_ACCENT);
    const textColor = readCssToken("--text-secondary", FALLBACK_TEXT);
    const gridColor = readCssToken("--border-subtle", FALLBACK_GRID);

    return {
      backgroundColor: "transparent",
      animationDuration: 260,
      grid: { left: 8, right: 20, top: 30, bottom: 8, containLabel: true },
      legend: {
        top: 0,
        right: 0,
        itemWidth: 10,
        itemHeight: 8,
        textStyle: { color: textColor, fontSize: 11 },
      },
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        formatter: formatChartTooltip,
      },
      xAxis: {
        type: "value",
        axisLabel: { color: textColor, fontSize: 10 },
        splitLine: { lineStyle: { color: gridColor } },
        axisLine: { lineStyle: { color: gridColor } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: top.map((file) => baseName(file.file)),
        axisLabel: {
          color: textColor,
          fontSize: 10,
          width: 96,
          overflow: "truncate",
        },
        axisLine: { lineStyle: { color: gridColor } },
        axisTick: { show: false },
      },
      series: [
        {
          name: "Executable",
          type: "bar",
          barGap: "18%",
          data: top.map((file) => file.executable_lines),
          itemStyle: { color: axisColor, borderRadius: [0, 3, 3, 0] },
        },
        {
          name: "Covered",
          type: "bar",
          data: top.map((file) => file.covered_lines),
          itemStyle: { color: coverageColor, borderRadius: [0, 3, 3, 0] },
        },
        {
          name: "Blockers",
          type: "bar",
          data: top.map((file) => file.blocker_count),
          itemStyle: { color: accentColor, borderRadius: [0, 3, 3, 0] },
        },
      ],
    };
  }, [files]);

  const refreshCoverage = useCallback(
    async (targetId: string): Promise<void> => {
      setRefreshing(true);
      setRefreshMessage(null);
      try {
        const response = await fetch("/api/coverage/refresh", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target_id: targetId }),
        });
        if (!response.ok) {
          setRefreshMessage(
            `Coverage refresh failed with status ${response.status}.`,
          );
          return;
        }
        setRefreshMessage("Coverage refreshed.");
      } catch {
        setRefreshMessage("Coverage refresh could not reach the worker.");
      } finally {
        setRefreshing(false);
      }
    },
    [],
  );

  const handleRefresh = useCallback(() => {
    if (isReplay || activeTargetId === null) {
      return;
    }
    void refreshCoverage(activeTargetId);
  }, [isReplay, activeTargetId, refreshCoverage]);

  const handleTargetChange = useCallback(
    (value: string) => {
      setActiveTargetId(value);
      setSelectedTargetId(value);
      setSelectedFile(null);
      setSelectedLine(null);
      setHighlightLine(null);
    },
    [setSelectedTargetId],
  );

  const handleSelectFile = useCallback((file: string) => {
    setSelectedFile(file);
    setSelectedLine(null);
    setHighlightLine(null);
  }, []);

  const handleSelectLine = useCallback((line: number) => {
    setSelectedLine(line);
  }, []);

  const handleSynthesize = useCallback(
    (blocker: CoverageBlocker) => {
      if (activeTargetId === null) {
        return;
      }
      jumpToSynthesis({
        targetId: activeTargetId,
        file: blocker.file,
        line: blockerLineNumber(blocker),
        blockerKind: blocker.blocker_kind,
        functionName: blocker.function_name,
      });
    },
    [activeTargetId, jumpToSynthesis],
  );

  const handleJumpToBlocker = useCallback((blocker: CoverageBlocker) => {
    setSelectedFile(blocker.file);
    const lineNumber = blockerLineNumber(blocker);
    if (typeof lineNumber === "number") {
      setSelectedLine(lineNumber);
      setHighlightLine(lineNumber);
      setJumpNonce((value) => value + 1);
    }
  }, []);

  useEffect(() => {
    if (targets.length === 0) {
      setActiveTargetId(null);
      return;
    }

    if (
      activeTargetId !== null &&
      targets.some((t) => t.target_id === activeTargetId)
    ) {
      return;
    }

    if (
      selectedTargetId !== null &&
      targets.some((t) => t.target_id === selectedTargetId)
    ) {
      setActiveTargetId(selectedTargetId);
      return;
    }

    setActiveTargetId(targets[0].target_id);
  }, [targets, activeTargetId, selectedTargetId]);

  useEffect(() => {
    if (
      selectedTargetId !== null &&
      targets.some((t) => t.target_id === selectedTargetId) &&
      selectedTargetId !== activeTargetId
    ) {
      setActiveTargetId(selectedTargetId);
      setSelectedFile(null);
      setSelectedLine(null);
      setHighlightLine(null);
    }
  }, [selectedTargetId, targets, activeTargetId]);

  useEffect(() => {
    if (!coverageJump) {
      return;
    }

    if (targets.some((t) => t.target_id === coverageJump.targetId)) {
      setActiveTargetId(coverageJump.targetId);
    }

    const targetFiles = files;
    const exact = targetFiles.find((file) => file.file === coverageJump.file);
    const byBase = targetFiles.find(
      (file) => baseName(file.file) === baseName(coverageJump.file),
    );
    const matched = exact ?? byBase ?? null;

    if (matched) {
      setSelectedFile(matched.file);
    } else {
      setSelectedFile(coverageJump.file);
    }

    if (typeof coverageJump.line === "number") {
      setSelectedLine(coverageJump.line);
      setHighlightLine(coverageJump.line);
      setJumpNonce((value) => value + 1);
    } else {
      setSelectedLine(null);
      setHighlightLine(null);
    }

    clearJumps();
  }, [coverageJump, targets, files, clearJumps]);

  useEffect(() => {
    if (highlightLine === null || jumpNonce === 0) {
      return;
    }
    const container = sourceRef.current;
    if (!container) {
      return;
    }
    const target = container.querySelector<HTMLElement>(
      `[data-line="${highlightLine}"]`,
    );
    if (target) {
      target.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  }, [highlightLine, jumpNonce, selectedFile]);

  const hasTargets = targets.length > 0;
  const hasReport = report !== null;

  const targetLabel = (target: TargetSpec): string =>
    target.name ?? target.target_id;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <ContextStrip tabId="coverage" />

      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-auto p-4">
        <GlassCard compact>
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex min-w-0 items-center gap-2">
              <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                Target
              </span>
              <Select.Root
                value={activeTargetId ?? undefined}
                onValueChange={handleTargetChange}
                disabled={!hasTargets}
              >
                <Select.Trigger
                  placeholder="Select target"
                  className="min-w-48"
                />
                <Select.Content position="popper">
                  {targets.map((target) => (
                    <Select.Item key={target.target_id} value={target.target_id}>
                      {targetLabel(target)}
                    </Select.Item>
                  ))}
                </Select.Content>
              </Select.Root>
            </div>

            <TooltipHint helpKey="coverage">
              <button
                type="button"
                onClick={handleRefresh}
                disabled={isReplay || refreshing || activeTargetId === null}
                className={ACTION_BUTTON_CLASS}
              >
                <RefreshCw
                  size={12}
                  strokeWidth={1.8}
                  aria-hidden="true"
                  className={refreshing ? "animate-spin" : undefined}
                />
                Refresh Coverage
              </button>
            </TooltipHint>

            {refreshMessage !== null ? (
              <span className="text-[11px] text-[var(--text-muted)]">
                {refreshMessage}
              </span>
            ) : null}

            <div className="ml-auto grid grid-cols-2 gap-2 sm:grid-cols-4">
              <KpiTile
                label="Static Reachable"
                value={formatCompact(staticReachable)}
                helpKey="static_reachable"
              />
              <KpiTile
                label="Dynamically Hit"
                value={formatCompact(dynamicHit)}
                helpKey="dynamically_hit"
              />
              <KpiTile
                label="Line Coverage"
                value={`${linePercent.toFixed(1)}%`}
                helpKey="line_coverage_pct"
              />
              <KpiTile
                label="Open Blockers"
                value={formatCompact(blockers.length)}
                tone={blockers.length > 0 ? "err" : "default"}
                helpKey="blocker_hotspot"
              />
            </div>
          </div>
        </GlassCard>

        {!hasTargets ? (
          <EmptyState
            icon={<FileCode2 aria-hidden="true" />}
            title="No targets configured"
            description="Add a target to the campaign to inspect line coverage and blocker hotspots."
          />
        ) : !hasReport ? (
          <EmptyState
            icon={<AlertTriangle aria-hidden="true" />}
            title="No coverage report yet"
            description="Run a coverage refresh to collect static reachability and dynamic hit data for this target."
            action={
              <button
                type="button"
                onClick={handleRefresh}
                disabled={isReplay || refreshing || activeTargetId === null}
                className={ACTION_BUTTON_CLASS}
              >
                <RefreshCw
                  size={12}
                  strokeWidth={1.8}
                  aria-hidden="true"
                  className={refreshing ? "animate-spin" : undefined}
                />
                Refresh Coverage
              </button>
            }
          />
        ) : (
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-[260px_1fr_340px]">
            <GlassCard
              title="Source Files"
              subtitle={`${files.length} files`}
              compact
              className="min-h-0"
            >
              <div className="mb-2 flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1">
                <Search
                  size={12}
                  strokeWidth={1.8}
                  aria-hidden="true"
                  className="shrink-0 text-[var(--text-muted)]"
                />
                <input
                  type="text"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Filter files"
                  aria-label="Filter source files"
                  className="min-w-0 flex-1 bg-transparent text-[12px] leading-5 text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
                />
              </div>

              <div className="flex max-h-[560px] flex-col gap-1 overflow-auto">
                {visibleFiles.length === 0 ? (
                  <p className="px-1 py-2 text-[11px] text-[var(--text-muted)]">
                    No files match this filter.
                  </p>
                ) : (
                  visibleFiles.map((file) => {
                    const pct = coveragePercent(
                      file.covered_lines,
                      file.executable_lines,
                    );
                    const isActive = file.file === selectedFile;
                    return (
                      <button
                        key={file.file}
                        type="button"
                        onClick={() => handleSelectFile(file.file)}
                        className={joinClasses(
                          "flex w-full flex-col gap-1 rounded-md border px-2 py-1.5 text-left transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
                          isActive
                            ? "border-[var(--accent-primary)] bg-[var(--bg-elevated)]"
                            : "border-transparent hover:border-[var(--border-subtle)] hover:bg-[var(--bg-elevated)]",
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="min-w-0 truncate text-[12px] font-medium text-[var(--text-primary)]"
                            title={file.file}
                          >
                            {baseName(file.file)}
                          </span>
                          {file.blocker_count > 0 ? (
                            <StatusBadge tone="err">
                              {file.blocker_count}
                            </StatusBadge>
                          ) : null}
                        </div>
                        <div className="flex items-center justify-between gap-2 text-[10px] text-[var(--text-muted)]">
                          <span className="font-mono tabular-nums">
                            {formatCompact(file.covered_lines)}/
                            {formatCompact(file.executable_lines)}
                          </span>
                          <span className="font-mono tabular-nums">
                            {pct.toFixed(1)}%
                          </span>
                        </div>
                        <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--border-subtle)]">
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${pct}%`,
                              backgroundColor: "var(--data-coverage)",
                            }}
                          />
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </GlassCard>

            <GlassCard
              title={selectedFile ? baseName(selectedFile) : "Line Coverage"}
              subtitle={selectedFile ?? "Select a file to inspect lines"}
              compact
              className="min-h-0"
            >
              {selectedFile === null ? (
                <p className="px-1 py-4 text-[12px] text-[var(--text-secondary)]">
                  Pick a source file on the left to view line coverage and
                  blocker hotspots.
                </p>
              ) : lines.length === 0 ? (
                <p className="px-1 py-4 text-[12px] text-[var(--text-secondary)]">
                  No line level coverage data is available for this file.
                </p>
              ) : (
                <div
                  ref={sourceRef}
                  className="max-h-[560px] overflow-auto rounded-md border border-[var(--border-subtle)]"
                >
                  {lines.map((line) => {
                    const lineBlockers = blockersByLine.get(line.line) ?? [];
                    const hasBlocker = lineBlockers.length > 0;
                    const isSelected = selectedLine === line.line;
                    const isHighlighted = highlightLine === line.line;

                    let gutterColor = "var(--border-subtle)";
                    if (hasBlocker) {
                      gutterColor = "var(--accent-primary)";
                    } else if (line.covered) {
                      gutterColor = "var(--data-coverage)";
                    }

                    return (
                      <div
                        key={line.line}
                        data-line={line.line}
                        onClick={() => handleSelectLine(line.line)}
                        className={joinClasses(
                          "flex cursor-pointer items-start gap-2 border-b border-[var(--border-subtle)] px-2 py-1 last:border-b-0",
                          isSelected && "bg-[var(--bg-elevated)]",
                        )}
                        style={
                          isHighlighted
                            ? {
                                borderLeft:
                                  "2px solid var(--accent-primary)",
                              }
                            : undefined
                        }
                      >
                        <span
                          aria-hidden="true"
                          className="mt-0.5 h-4 w-1 shrink-0 rounded-sm"
                          style={{ backgroundColor: gutterColor }}
                        />
                        <span className="w-10 shrink-0 text-right font-mono text-[11px] tabular-nums text-[var(--text-muted)]">
                          {line.line}
                        </span>
                        <span className="w-12 shrink-0 text-right font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
                          {formatCompact(line.hits)}
                        </span>
                        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-[var(--text-primary)]">
                          {line.text ?? ""}
                        </span>
                        {hasBlocker ? (
                          <span className="flex shrink-0 items-center gap-1">
                            <StatusBadge tone="err">Blocker</StatusBadge>
                            <button
                              type="button"
                              onClick={(event) => {
                                event.stopPropagation();
                                handleSynthesize(lineBlockers[0]);
                              }}
                              className={SEED_BUTTON_CLASS}
                            >
                              <Sparkles
                                size={10}
                                strokeWidth={1.8}
                                aria-hidden="true"
                              />
                              Synthesize Seed
                            </button>
                          </span>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              )}
            </GlassCard>

            <div className="flex min-h-0 flex-col gap-4">
              <GlassCard
                title="Reachability Gap"
                subtitle="Top 10 files by executable lines"
                compact
              >
                <TokenEChart option={chartOption} height={220} />
              </GlassCard>

              <GlassCard
                title="Blockers"
                subtitle={
                  fileBlockers.length > 0
                    ? `${fileBlockers.length} in selected file`
                    : `${blockers.length} across target`
                }
                compact
                className="min-h-0"
              >
                {rankedBlockers.length === 0 ? (
                  <p className="px-1 py-3 text-[12px] text-[var(--text-secondary)]">
                    No blocker hotspots recorded for this target.
                  </p>
                ) : (
                  <div className="flex max-h-[360px] flex-col gap-2 overflow-auto">
                    {rankedBlockers.map((blocker, index) => {
                      const lineNumber = blockerLineNumber(blocker);
                      return (
                        <div
                          key={`${blocker.file}:${lineNumber ?? index}:${index}`}
                          className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2"
                        >
                          <button
                            type="button"
                            onClick={() => handleJumpToBlocker(blocker)}
                            className="flex w-full flex-col gap-1 text-left focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="min-w-0 truncate text-[12px] font-medium text-[var(--text-primary)]">
                                {blocker.function_name ?? "Unnamed function"}
                              </span>
                              {typeof blocker.priority_score === "number" ? (
                                <span className="shrink-0 font-mono text-[11px] tabular-nums text-[var(--text-muted)]">
                                  {blocker.priority_score.toFixed(1)}
                                </span>
                              ) : null}
                            </div>
                            <div className="flex items-center gap-2 text-[10px] text-[var(--text-muted)]">
                              <span className="min-w-0 truncate font-mono">
                                {baseName(blocker.file)}
                                {typeof lineNumber === "number"
                                  ? `:${lineNumber}`
                                  : ""}
                              </span>
                              {blocker.blocker_kind ? (
                                <StatusBadge tone="warn">
                                  {blocker.blocker_kind}
                                </StatusBadge>
                              ) : null}
                            </div>
                          </button>
                          <div className="mt-1.5 flex justify-end">
                            <button
                              type="button"
                              onClick={() => handleSynthesize(blocker)}
                              className={SEED_BUTTON_CLASS}
                            >
                              <Sparkles
                                size={10}
                                strokeWidth={1.8}
                                aria-hidden="true"
                              />
                              Synthesize Seed
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </GlassCard>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default CoverageView;
