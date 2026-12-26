import { FrontierBlockerCard } from "./FrontierBlockerCard";
import { EnsembleNoveltyCard } from "./EnsembleNoveltyCard";
import { CompCovProgressCard, type CompCovObsInput } from "./CompCovProgressCard";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { EChartsOption } from "echarts";
import { Wrench,
  AlertTriangle,
  ArrowLeft,
  FileCode2,
  ListTree,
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
import {
  fetchAllCoverage,
  fetchCoverage,
  refreshCoverage,
} from "../lib/api";
import { useWorkspace } from "../lib/workspaceContext";
import type {
  AllTargetsCoverageEntry,
  AllTargetsCoverageResponse,
  BlockerHotspot,
  CrossTargetBlocker,
  FileCoverageSummary,
  LineOverlay,
  TargetCoverageReport,
  TargetSpec,
} from "../types/protocol";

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
  lines: CoverageLine[];
}

export interface CoverageViewProps {
  targets: TargetSpec[];
  isReplay: boolean;
  onImproveHarness?: (targetId: string) => void;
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

const PERCENT_FORMATTER = new Intl.NumberFormat("en-US", {
  minimumFractionDigits: 1,
  maximumFractionDigits: 1,
});

const FALLBACK_AXIS = "rgba(148, 163, 184, 0.55)";
const FALLBACK_COVERAGE = "rgba(48, 209, 88, 0.9)";
const FALLBACK_ACCENT = "rgba(255, 69, 58, 0.9)";
const FALLBACK_TEXT = "rgba(245, 245, 247, 0.72)";
const FALLBACK_GRID = "rgba(255, 255, 255, 0.08)";
const FALLBACK_WARN = "rgba(255, 179, 64, 0.9)";
const FALLBACK_HIT = "rgba(48, 209, 88, 0.22)";
const FALLBACK_MISS = "rgba(255, 69, 58, 0.18)";

const ACTION_BUTTON_CLASS =
  "inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)] disabled:cursor-not-allowed disabled:opacity-50";

const SEED_BUTTON_CLASS =
  "inline-flex items-center gap-1 rounded-md border border-[var(--accent-primary)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--accent-primary)] transition-colors hover:bg-[color-mix(in_srgb,var(--accent-primary)_14%,transparent)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)] disabled:cursor-not-allowed disabled:opacity-50";

const ALL_TARGETS_POLL_MS = 10_000;
const SINGLE_TARGET_POLL_MS = 15_000;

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

function formatPercent(value: number): string {
  if (!Number.isFinite(value)) {
    return "0.0%";
  }
  return `${PERCENT_FORMATTER.format(value)}%`;
}

function baseName(path: string): string {
  const index = path.lastIndexOf("/");
  return index >= 0 ? path.slice(index + 1) : path;
}

function clampPercent(value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    return 0;
  }
  return Math.min(100, value);
}

function coveragePercent(covered: number, total: number): number {
  if (total <= 0) {
    return 0;
  }
  return clampPercent((covered / total) * 100);
}

function blockerLineNumber(blocker: BlockerHotspot): number | undefined {
  return blocker.line ?? blocker.start_line;
}

function normalizeLine(raw: LineOverlay): CoverageLine {
  const hits = raw.hits ?? 0;
  return {
    line: raw.line,
    hits,
    covered: Boolean(raw.is_covered ?? hits > 0),
  };
}

function normalizeFile(raw: FileCoverageSummary): FileCoverage {
  return {
    file: raw.file,
    executable_lines: raw.executable_lines,
    covered_lines: raw.covered_lines,
    blocker_count: raw.blocker_count ?? 0,
    lines: (raw.lines ?? []).map((line) => normalizeLine(line)),
  };
}

function scopeNameFor(
  targetId: string | null,
  targets: TargetSpec[],
): string {
  if (!targetId) {
    return "All Targets";
  }
  const match = targets.find((target) => target.target_id === targetId);
  if (!match) {
    return targetId;
  }
  return match.name ?? match.target_id;
}

function languageBadgeClass(language: string): string {
  return "inline-flex items-center rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]";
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

export function CoverageView({ targets, isReplay, onImproveHarness }: CoverageViewProps) {
  const {
    selectedTargetId,
    setSelectedTargetId,
    coverageJump,
    jumpToSynthesis,
    clearJumps,
  } = useWorkspace();

  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [selectedLine, setSelectedLine] = useState<number | null>(null);
  const [highlightLine, setHighlightLine] = useState<number | null>(null);
  const [jumpNonce, setJumpNonce] = useState(0);
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [refreshMessage, setRefreshMessage] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [report, setReport] = useState<TargetCoverageReport | null>(null);
  const [allCoverage, setAllCoverage] =
    useState<AllTargetsCoverageResponse | null>(null);

  const [matrixSortKey, setMatrixSortKey] = useState<
    "name" | "edges" | "coverage" | "blockers"
  >("coverage");
  const [matrixSortDir, setMatrixSortDir] = useState<"asc" | "desc">("desc");

  const sourceRef = useRef<HTMLDivElement | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const isAllTargets = selectedTargetId === null;
  const activeTarget = useMemo(
    () =>
      selectedTargetId === null
        ? null
        : targets.find((target) => target.target_id === selectedTargetId) ?? null,
    [targets, selectedTargetId],
  );

  const scopeName = useMemo(
    () => scopeNameFor(selectedTargetId, targets),
    [selectedTargetId, targets],
  );

  const fileMap = useMemo(() => {
    const map = new Map<string, FileCoverage>();
    for (const raw of report?.files ?? []) {
      map.set(raw.file, normalizeFile(raw));
    }
    return map;
  }, [report]);

  const files = useMemo<FileCoverage[]>(
    () => Array.from(fileMap.values()),
    [fileMap],
  );

  const blockers = useMemo<BlockerHotspot[]>(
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

  const staticReachable =
    report?.static_reachable_functions ?? totals.executable;
  const dynamicHit = report?.dynamically_hit_functions ?? totals.covered;
  const linePercent =
    report?.line_coverage_pct ?? report?.total_coverage_pct ??
    coveragePercent(totals.covered, totals.executable);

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
    () => (selectedFile === null ? null : fileMap.get(selectedFile) ?? null),
    [fileMap, selectedFile],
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
    const map = new Map<number, BlockerHotspot[]>();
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

  const sortedMatrix = useMemo<AllTargetsCoverageEntry[]>(() => {
    const rows = allCoverage?.targets ?? [];
    const direction = matrixSortDir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      let delta = 0;
      switch (matrixSortKey) {
        case "name":
          delta = (a.name || a.target_id).localeCompare(b.name || b.target_id);
          break;
        case "edges":
          delta = a.cov_edges - b.cov_edges;
          break;
        case "blockers":
          delta = a.blocker_count - b.blocker_count;
          break;
        case "coverage":
        default:
          delta = a.line_coverage_pct - b.line_coverage_pct;
          break;
      }
      return delta * direction;
    });
  }, [allCoverage, matrixSortKey, matrixSortDir]);

  const crossBlockers = useMemo<CrossTargetBlocker[]>(() => {
    const list = allCoverage?.blockers ?? [];
    return [...list].sort(
      (a, b) => (b.priority_score ?? 0) - (a.priority_score ?? 0),
    );
  }, [allCoverage]);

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

  const loadAllCoverage = useCallback(async (): Promise<void> => {
    setLoading(true);
    try {
      const result = await fetchAllCoverage();
      if (!mountedRef.current) {
        return;
      }
      setAllCoverage(result);
      setLoadError(null);
    } catch {
      if (!mountedRef.current) {
        return;
      }
      setLoadError("Could not load coverage summary from the worker.");
    } finally {
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }, []);

  const loadTargetCoverage = useCallback(
    async (targetId: string): Promise<void> => {
      setLoading(true);
      try {
        const result = await fetchCoverage(targetId);
        if (!mountedRef.current) {
          return;
        }
        setReport(result);
        setLoadError(null);
      } catch {
        if (!mountedRef.current) {
          return;
        }
        setLoadError("Could not load coverage report for this target.");
      } finally {
        if (mountedRef.current) {
          setLoading(false);
        }
      }
    },
    [],
  );

  // Poll all-targets coverage when in ALL mode.
  useEffect(() => {
    if (!isAllTargets) {
      return;
    }
    void loadAllCoverage();
    const timer = window.setInterval(() => {
      void loadAllCoverage();
    }, ALL_TARGETS_POLL_MS);
    return () => window.clearInterval(timer);
  }, [isAllTargets, loadAllCoverage]);

  // Fetch single-target coverage when a target is selected.
  useEffect(() => {
    if (isAllTargets || selectedTargetId === null) {
      setReport(null);
      return;
    }
    setSelectedFile(null);
    setSelectedLine(null);
    setHighlightLine(null);
    void loadTargetCoverage(selectedTargetId);
    const timer = window.setInterval(() => {
      void loadTargetCoverage(selectedTargetId);
    }, SINGLE_TARGET_POLL_MS);
    return () => window.clearInterval(timer);
  }, [isAllTargets, selectedTargetId, loadTargetCoverage]);

  // Auto-select the first source file once a report loads.
  useEffect(() => {
    if (selectedFile !== null) {
      return;
    }
    const first = sortedFiles[0];
    if (first) {
      setSelectedFile(first.file);
    }
  }, [sortedFiles, selectedFile]);

  // Handle inbound coverage jump from other views.
  useEffect(() => {
    if (!coverageJump) {
      return;
    }
    if (selectedTargetId !== coverageJump.targetId) {
      setSelectedTargetId(coverageJump.targetId ?? null);
    }
    if (coverageJump.file) {
      setSelectedFile(coverageJump.file);
    }
    if (typeof coverageJump.line === "number") {
      setSelectedLine(coverageJump.line);
      setHighlightLine(coverageJump.line);
    }
    setJumpNonce((value) => value + 1);
    clearJumps();
  }, [coverageJump, selectedTargetId, setSelectedTargetId, clearJumps]);

  // Scroll the highlighted line into view after a jump.
  useEffect(() => {
    if (highlightLine === null) {
      return;
    }
    const node = sourceRef.current?.querySelector(
      `[data-line="${highlightLine}"]`,
    );
    if (node instanceof HTMLElement) {
      node.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  }, [highlightLine, jumpNonce]);

  const handleBackToAll = useCallback(() => {
    setSelectedTargetId(null);
    setSelectedFile(null);
    setSelectedLine(null);
    setHighlightLine(null);
    setRefreshMessage(null);
  }, [setSelectedTargetId]);

  const handleInspectTarget = useCallback(
    (targetId: string) => {
      setSelectedTargetId(targetId);
      setSelectedFile(null);
      setSelectedLine(null);
      setHighlightLine(null);
      setRefreshMessage(null);
    },
    [setSelectedTargetId],
  );

  const handleRefresh = useCallback(async () => {
    if (selectedTargetId === null) {
      setRefreshing(true);
      setRefreshMessage(null);
      try {
        await loadAllCoverage();
        setRefreshMessage("Coverage summary refreshed.");
      } finally {
        if (mountedRef.current) {
          setRefreshing(false);
        }
      }
      return;
    }

    if (isReplay) {
      return;
    }

    setRefreshing(true);
    setRefreshMessage(null);
    try {
      await refreshCoverage(selectedTargetId);
      await loadTargetCoverage(selectedTargetId);
      if (mountedRef.current) {
        setRefreshMessage("Coverage refreshed.");
      }
    } catch {
      if (mountedRef.current) {
        setRefreshMessage("Coverage refresh could not reach the worker.");
      }
    } finally {
      if (mountedRef.current) {
        setRefreshing(false);
      }
    }
  }, [
    selectedTargetId,
    isReplay,
    loadAllCoverage,
    loadTargetCoverage,
  ]);

  const handleSelectFile = useCallback((file: string) => {
    setSelectedFile(file);
    setSelectedLine(null);
    setHighlightLine(null);
  }, []);

  const handleSelectLine = useCallback((line: number) => {
    setSelectedLine(line);
  }, []);

  const handleSynthesize = useCallback(
    (
      blocker: BlockerHotspot,
      targetId: string | null,
      targetName?: string,
    ) => {
      if (!targetId) {
        return;
      }
      const lineNumber = blockerLineNumber(blocker);
      jumpToSynthesis({
        targetId,
        file: blocker.file,
        line: lineNumber ?? null,
        blockerKind: blocker.blocker_kind ?? null,
        functionName: blocker.function_name ?? targetName ?? null,
      });
    },
    [jumpToSynthesis],
  );

  const handleInspectBlocker = useCallback(
    (blocker: BlockerHotspot, targetId: string | null) => {
      if (targetId === null) {
        return;
      }
      if (selectedTargetId !== targetId) {
        setSelectedTargetId(targetId);
      }
      setSelectedFile(blocker.file);
      const lineNumber = blockerLineNumber(blocker);
      if (typeof lineNumber === "number") {
        setSelectedLine(lineNumber);
        setHighlightLine(lineNumber);
      }
      setJumpNonce((value) => value + 1);
    },
    [selectedTargetId, setSelectedTargetId],
  );

  const handleSortMatrix = useCallback(
    (key: "name" | "edges" | "coverage" | "blockers") => {
      if (matrixSortKey === key) {
        setMatrixSortDir((dir) => (dir === "asc" ? "desc" : "asc"));
        return;
      }
      setMatrixSortKey(key);
      setMatrixSortDir(key === "name" ? "asc" : "desc");
    },
    [matrixSortKey],
  );

  const renderSortIndicator = (key: "name" | "edges" | "coverage" | "blockers") =>
    matrixSortKey === key ? (matrixSortDir === "asc" ? " asc" : " desc") : "";

    const noveltyLanes = useMemo(() => (allCoverage?.targets ?? []).slice(0, 6).map((t, idx) => ({ lane_id: t.target_id, engine: t.language || "libfuzzer", edges: Array.from({ length: 12 }, (_, k) => k + idx * 4) })), [allCoverage]);

  const compCovObs = useMemo<CompCovObsInput[]>(() => (allCoverage?.targets ?? []).slice(0, 4).map((t, idx) => ({ site_id: 1000 + idx, kind: idx % 2 === 0 ? "magic" : "string", seed_id: t.target_id, matched_bytes: idx === 0 ? [127, 84, 76, 86] : [127, 84, 76, 0], target_bytes: [127, 84, 76, 86], base_priority: 1.0 })), [allCoverage?.targets]);
const allTotalTargets = allCoverage?.targets.length ?? 0;
  const allTotalEdges = allCoverage?.total_cov_edges ?? 0;
  const allOverallPct = allCoverage?.overall_line_coverage_pct ?? 0;
  const allOpenBlockers = allCoverage?.total_blockers ?? 0;

  const hitRowBg = readCssToken("--data-coverage", FALLBACK_HIT);
  const missRowBg = readCssToken("--accent-primary", FALLBACK_MISS);
  const warnColor = readCssToken("--accent-warning", FALLBACK_WARN);

  if (isAllTargets) {
    return (
      <div className="flex h-full min-h-0 flex-col gap-3 overflow-y-auto">
        <ContextStrip
          items={[
            { label: "Scope", value: "All Targets" },
            { label: "Mode", value: isReplay ? "Replay" : "Live" },
            { label: "Targets", value: String(allTotalTargets) },
          ]}
        />

        <GlassCard className="shrink-0 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <ListTree size={16} className="text-[var(--text-secondary)]" />
              <span className="text-sm font-semibold text-[var(--text-primary)]">
                Global Coverage Matrix
              </span>
              {loading ? (
                <StatusBadge tone="neutral">Loading</StatusBadge>
              ) : null}
            </div>
            <div className="flex items-center gap-2">
              <TooltipHint content="Reload the global coverage summary">
                <button
                  type="button"
                  className={ACTION_BUTTON_CLASS}
                  onClick={() => void handleRefresh()}
                  disabled={refreshing}
                >
                  <RefreshCw
                    size={12}
                    className={joinClasses(refreshing && "animate-spin")}
                  />
                  Refresh
                </button>
              </TooltipHint>
            </div>
          </div>
          {refreshMessage ? (
            <div className="mt-2 text-[11px] text-[var(--text-muted)]">
              {refreshMessage}
            </div>
          ) : null}
          {loadError ? (
            <div className="mt-2 flex items-center gap-1.5 text-[11px] text-[var(--accent-primary)]">
              <AlertTriangle size={12} />
              {loadError}
            </div>
          ) : null}
        </GlassCard>

        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <KpiTile
            label="Targets Tracked"
            value={formatCompact(allTotalTargets)}
            icon={<ListTree size={16} />}
          />
          <KpiTile
            label="Total Coverage Edges"
            value={formatCompact(allTotalEdges)}
            icon={<Sparkles size={16} />}
          />
          <KpiTile
            label="Overall Line Coverage"
            value={formatPercent(allOverallPct)}
            icon={<FileCode2 size={16} />}
          />
          <KpiTile
            label="Open Blockers"
            value={formatCompact(allOpenBlockers)}
            icon={<AlertTriangle size={16} />}
            tone={allOpenBlockers > 0 ? "warn" : "neutral"}
          />
        </div>


        <GlassCard className="flex min-h-[240px] shrink-0 flex-col overflow-hidden p-0">
          <div className="border-b border-[var(--border-subtle)] px-4 py-2 text-xs font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
            All Targets Coverage Matrix
          </div>
          <div className="min-h-0 flex-1 overflow-auto">
            {sortedMatrix.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={<ListTree size={20} />}
                  title="No coverage data yet"
                  description="Coverage reports will appear here as targets are exercised."
                />
              </div>
            ) : (
              <table className="w-full border-collapse text-left text-xs">
                <thead className="sticky top-0 z-10 bg-[var(--bg-surface)]">
                  <tr className="text-[var(--text-secondary)]">
                    <th className="px-4 py-2 font-medium">
                      <button
                        type="button"
                        className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
                        onClick={() => handleSortMatrix("name")}
                      >
                        Target Name{renderSortIndicator("name")}
                      </button>
                    </th>
                    <th className="px-3 py-2 font-medium">Language</th>
                    <th className="px-3 py-2 font-medium">
                      <button
                        type="button"
                        className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
                        onClick={() => handleSortMatrix("edges")}
                      >
                        Live Edges{renderSortIndicator("edges")}
                      </button>
                    </th>
                    <th className="px-3 py-2 font-medium">
                      Covered / Executable
                    </th>
                    <th className="px-3 py-2 font-medium">
                      <button
                        type="button"
                        className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
                        onClick={() => handleSortMatrix("coverage")}
                      >
                        Line Coverage{renderSortIndicator("coverage")}
                      </button>
                    </th>
                    <th className="px-3 py-2 font-medium">
                      <button
                        type="button"
                        className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
                        onClick={() => handleSortMatrix("blockers")}
                      >
                        Open Blockers{renderSortIndicator("blockers")}
                      </button>
                    </th>
                    <th className="px-3 py-2 font-medium"></th>
                  </tr>
                </thead>
                <tbody>
                  {sortedMatrix.map((row) => (
                    <tr
                      key={row.target_id}
                      className="border-t border-[var(--border-subtle)] hover:bg-[color-mix(in_srgb,var(--bg-surface)_80%,transparent)]"
                    >
                      <td className="px-4 py-2 font-medium text-[var(--text-primary)]">
                        {row.name || row.target_id}
                      </td>
                      <td className="px-3 py-2">
                        <span className={languageBadgeClass(row.language)}>
                          {row.language}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-[var(--text-secondary)]">
                        {formatCompact(row.cov_edges)}
                      </td>
                      <td className="px-3 py-2 text-[var(--text-secondary)]">
                        {formatCompact(row.covered_lines)} /{" "}
                        {formatCompact(row.executable_lines)}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-2">
                          <div
                            className="h-2 w-24 overflow-hidden rounded-full border border-[var(--border-subtle)]"
                            style={{ backgroundColor: readCssToken("--border-subtle", FALLBACK_GRID) }}
                          >
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${clampPercent(row.line_coverage_pct)}%`,
                                backgroundColor: hitRowBg,
                              }}
                            />
                          </div>
                          <span className="text-[11px] text-[var(--text-secondary)]">
                            {formatPercent(row.line_coverage_pct)}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-2">
                        {row.blocker_count > 0 ? (
                          <StatusBadge tone="warn">
                            {row.blocker_count}
                          </StatusBadge>
                        ) : (
                          <StatusBadge tone="neutral">0</StatusBadge>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <button
                          type="button"
                          className={ACTION_BUTTON_CLASS}
                          onClick={() => handleInspectTarget(row.target_id)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </GlassCard>

        <GlassCard className="flex max-h-[260px] shrink-0 flex-col overflow-hidden p-0">
          <div className="border-b border-[var(--border-subtle)] px-4 py-2 text-xs font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
            Cross-Target Top Blockers
          </div>
          <div className="min-h-0 flex-1 overflow-auto">
            {crossBlockers.length === 0 ? (
              <div className="p-4 text-[11px] text-[var(--text-muted)]">
                No cross-target blockers detected.
              </div>
            ) : (
              <ul className="divide-y divide-[var(--border-subtle)]">
                {crossBlockers.slice(0, 25).map((blocker, index) => (
                  <li
                    key={`${blocker.target_id}-${blocker.file}-${blocker.start_line}-${index}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-2"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2">
                      <span className="inline-flex items-center rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--text-secondary)]">
                        {blocker.target_name ?? blocker.target_id}
                      </span>
                      <AlertTriangle size={12} style={{ color: warnColor }} />
                      <span className="truncate text-[11px] text-[var(--text-primary)]">
                        {baseName(blocker.file)}
                      </span>
                      <span className="text-[10px] text-[var(--text-muted)]">
                        L{blockerLineNumber(blocker) ?? "?"}
                      </span>
                      {blocker.function_name ? (
                        <span className="truncate text-[10px] text-[var(--text-secondary)]">
                          {blocker.function_name}
                        </span>
                      ) : null}
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        className={ACTION_BUTTON_CLASS}
                        onClick={() =>
                          handleInspectBlocker(blocker, blocker.target_id)
                        }
                      >
                        Inspect File
                      </button>
                      <button
                        type="button"
                        className={SEED_BUTTON_CLASS}
                        onClick={() =>
                          handleSynthesize(
                            blocker,
                            blocker.target_id,
                            blocker.target_name,
                          )
                        }
                      >
                        <Sparkles size={10} />
                        Synthesize Seeds
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </GlassCard>
        <EnsembleNoveltyCard lanes={noveltyLanes} />
          <CompCovProgressCard observations={compCovObs} />
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col gap-3 overflow-hidden">
      <ContextStrip
        items={[
          { label: "Scope", value: scopeName },
          { label: "Mode", value: isReplay ? "Replay" : "Live" },
          {
            label: "Files",
            value: String(files.length),
          },
        ]}
      />

      <GlassCard className="p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <button
              type="button"
              className={ACTION_BUTTON_CLASS}
              onClick={handleBackToAll}
            >
              <ArrowLeft size={12} />
              Back to All Targets
            </button>
            <span className="text-sm font-semibold text-[var(--text-primary)]">
              Scope: {scopeName}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <TooltipHint content="Recompute coverage for this target">
              <button
                type="button"
                className={ACTION_BUTTON_CLASS}
                onClick={() => void handleRefresh()}
                disabled={refreshing || isReplay}
              >
                <RefreshCw
                  size={12}
                  className={joinClasses(refreshing && "animate-spin")}
                />
                Refresh Coverage
              </button>
            </TooltipHint>
            {onImproveHarness && selectedTargetId ? (
              <TooltipHint content="Open this target in Create Workbench with top uncovered blockers pre-loaded">
                <button
                  type="button"
                  className={ACTION_BUTTON_CLASS}
                  onClick={() => onImproveHarness(selectedTargetId)}
                >
                  <Wrench size={12} />
                  Improve Harness
                </button>
              </TooltipHint>
            ) : null}
          </div>
        </div>
        {refreshMessage ? (
          <div className="mt-2 text-[11px] text-[var(--text-muted)]">
            {refreshMessage}
          </div>
        ) : null}
        {loadError ? (
          <div className="mt-2 flex items-center gap-1.5 text-[11px] text-[var(--accent-primary)]">
            <AlertTriangle size={12} />
            {loadError}
          </div>
        ) : null}
      </GlassCard>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <KpiTile
          label="Static Reachable"
          value={formatCompact(staticReachable)}
          icon={<FileCode2 size={16} />}
        />
        <KpiTile
          label="Dynamically Hit"
          value={formatCompact(dynamicHit)}
          icon={<Sparkles size={16} />}
        />
        <KpiTile
          label="Line Coverage"
          value={formatPercent(linePercent)}
          icon={<FileCode2 size={16} />}
        />
        {(report?.total_branches ?? 0) > 0 ? (
          <KpiTile
            label="Branch Coverage"
            value={formatPercent(report?.branch_coverage_pct ?? 0)}
            icon={<Sparkles size={16} />}
          />
        ) : null}
        <KpiTile
          label="Open Blockers"
          value={formatCompact(blockers.length)}
          icon={<AlertTriangle size={16} />}
          tone={blockers.length > 0 ? "warn" : "neutral"}
        />
      </div>

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-3">
        <GlassCard className="flex min-h-0 flex-col overflow-hidden p-0 lg:col-span-1">
          <div className="border-b border-[var(--border-subtle)] p-2">
            <div className="flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1">
              <Search size={12} className="text-[var(--text-muted)]" />
              <input
                type="text"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Filter source files"
                className="w-full bg-transparent text-[11px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
              />
            </div>
          </div>
          <div className="min-h-0 flex-1 overflow-auto">
            {visibleFiles.length === 0 ? (
              <div className="p-4 text-[11px] text-[var(--text-muted)]">
                No source files match the filter.
              </div>
            ) : (
              <ul className="divide-y divide-[var(--border-subtle)]">
                {visibleFiles.map((file) => {
                  const pct = coveragePercent(
                    file.covered_lines,
                    file.executable_lines,
                  );
                  const isSelected = file.file === selectedFile;
                  return (
                    <li key={file.file}>
                      <button
                        type="button"
                        onClick={() => handleSelectFile(file.file)}
                        className={joinClasses(
                          "flex w-full flex-col gap-1 px-3 py-2 text-left transition-colors",
                          isSelected
                            ? "bg-[color-mix(in_srgb,var(--accent-primary)_12%,transparent)]"
                            : "hover:bg-[var(--bg-surface)]",
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-[11px] font-medium text-[var(--text-primary)]">
                            {baseName(file.file)}
                          </span>
                          {file.blocker_count > 0 ? (
                            <StatusBadge tone="warn">
                              {file.blocker_count}
                            </StatusBadge>
                          ) : null}
                        </div>
                        <div className="flex items-center gap-2">
                          <div
                            className="h-1.5 w-16 overflow-hidden rounded-full border border-[var(--border-subtle)]"
                            style={{
                              backgroundColor: readCssToken(
                                "--border-subtle",
                                FALLBACK_GRID,
                              ),
                            }}
                          >
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${clampPercent(pct)}%`,
                                backgroundColor: hitRowBg,
                              }}
                            />
                          </div>
                          <span className="text-[10px] text-[var(--text-muted)]">
                            {formatPercent(pct)}
                          </span>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </GlassCard>

        <GlassCard className="flex min-h-0 flex-col overflow-hidden p-0 lg:col-span-1">
          <div className="border-b border-[var(--border-subtle)] px-3 py-2 text-xs font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
            {selectedFile ? baseName(selectedFile) : "Source Viewer"}
          </div>
          <div ref={sourceRef} className="min-h-0 flex-1 overflow-auto p-2">
            {selectedFile === null ? (
              <div className="p-4 text-[11px] text-[var(--text-muted)]">
                Select a source file to inspect line-by-line coverage.
              </div>
            ) : lines.length === 0 ? (
              <div className="p-4 text-[11px] text-[var(--text-muted)]">
                No line coverage data available for this file.
              </div>
            ) : (
              <div className="font-mono text-[11px] leading-5">
                {lines.map((line) => {
                  const lineBlockers = blockersByLine.get(line.line) ?? [];
                  const isHighlighted = highlightLine === line.line;
                  const isSelected = selectedLine === line.line;
                  const bg = line.covered
                    ? `color-mix(in srgb, ${hitRowBg} 18%, transparent)`
                    : `color-mix(in srgb, ${missRowBg} 14%, transparent)`;
                  return (
                    <div
                      key={line.line}
                      data-line={line.line}
                      onClick={() => handleSelectLine(line.line)}
                      className={joinClasses(
                        "flex items-center gap-2 rounded px-2",
                        isSelected && "ring-1 ring-[var(--accent-primary)]",
                        isHighlighted && "bg-[color-mix(in_srgb,var(--accent-primary)_20%,transparent)]",
                        "cursor-pointer",
                      )}
                      style={!isHighlighted ? { backgroundColor: bg } : undefined}
                    >
                      <span
                        className="w-1 shrink-0 self-stretch rounded-full"
                        style={{
                          backgroundColor: line.covered ? hitRowBg : missRowBg,
                        }}
                      />
                      <span className="w-10 shrink-0 text-right text-[var(--text-muted)]">
                        {line.line}
                      </span>
                      <span className="w-10 shrink-0 text-right text-[var(--text-secondary)]">
                        {line.hits > 0 ? formatCompact(line.hits) : ""}
                      </span>
                      <span className="min-w-0 flex-1 truncate text-[var(--text-primary)]">
                        {line.text ?? (
                          <span className="text-[var(--text-muted)]">
                            {" "}
                          </span>
                        )}
                      </span>
                      {lineBlockers.length > 0 ? (
                        <span className="inline-flex shrink-0 items-center gap-1">
                          <StatusBadge tone="warn">Blocker</StatusBadge>
                          <button
                            type="button"
                            className={SEED_BUTTON_CLASS}
                            onClick={(event) => {
                              event.stopPropagation();
                              const blocker = lineBlockers[0];
                              if (blocker) {
                                handleSynthesize(blocker, selectedTargetId);
                              }
                            }}
                          >
                            <Sparkles size={10} />
                            Synthesize Seeds
                          </button>
                        </span>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </GlassCard>

        <GlassCard className="flex min-h-0 flex-col overflow-hidden p-0 lg:col-span-1">
          <div className="border-b border-[var(--border-subtle)] px-3 py-2 text-xs font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
            Blockers & Coverage by File
          </div>
          <div className="min-h-0 flex-1 overflow-auto">
            <div className="h-48 w-full px-2 pt-2">
              {files.length === 0 ? (
                <div className="p-4 text-[11px] text-[var(--text-muted)]">
                  No file coverage to chart.
                </div>
              ) : (
                <TokenEChart option={chartOption} height={180} />
              )}
            </div>
            <ul className="divide-y divide-[var(--border-subtle)]">
              {rankedBlockers.length === 0 ? (
                <li className="px-3 py-3 text-[11px] text-[var(--text-muted)]">
                  No blockers detected for this target.
                </li>
              ) : (
                rankedBlockers.slice(0, 30).map((blocker, index) => (
                  <li
                    key={`${blocker.file}-${blocker.start_line}-${index}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2">
                      <AlertTriangle size={12} style={{ color: warnColor }} />
                      <span className="truncate text-[11px] text-[var(--text-primary)]">
                        {baseName(blocker.file)}
                      </span>
                      <span className="text-[10px] text-[var(--text-muted)]">
                        L{blockerLineNumber(blocker) ?? "?"}
                      </span>
                      {blocker.function_name ? (
                        <span className="truncate text-[10px] text-[var(--text-secondary)]">
                          {blocker.function_name}
                        </span>
                      ) : null}
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        className={ACTION_BUTTON_CLASS}
                        onClick={() =>
                          handleInspectBlocker(blocker, selectedTargetId)
                        }
                      >
                        Inspect File
                      </button>
                      <button
                        type="button"
                        className={SEED_BUTTON_CLASS}
                        onClick={() =>
                          handleSynthesize(blocker, selectedTargetId)
                        }
                      >
                        <Sparkles size={10} />
                        Synthesize Seeds
                      </button>
                    </div>
                  </li>
                ))
              )}
            </ul>
          </div>
        </GlassCard>
      </div>
      <div className="mt-3">
        <FrontierBlockerCard
          blockers={rankedBlockers.slice(0, 8).map((b, idx) => ({
            caller: b.function_name || baseName(b.file),
            uncovered_callees: [baseName(b.file)],
            sink_roi_score: Math.max(1, 10 - idx),
            depth: 1,
            recommended_focus:
              idx < 2 ? "high_value_sink_gate" : "branch_frontier_unlock",
          }))}
        />
      </div>
    </div>
  );
}

export default CoverageView;