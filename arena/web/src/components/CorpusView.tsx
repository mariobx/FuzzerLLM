import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent, DragEvent } from "react";
import { Select } from "@radix-ui/themes";
import type { ColumnDef } from "@tanstack/react-table";
import type { EChartsOption } from "echarts";
import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  FileUp,
  Flame,
  Minimize2,
  RefreshCw,
  Save,
  Sparkles,
  Upload,
  X,
} from "lucide-react";

import { DataTable } from "./DataTable";
import { TokenEChart, escapeTooltipHtml, readCssToken } from "./charts/TokenEChart";
import {
  ContextStrip,
  CopyChip,
  EmptyState,
  GlassCard,
  KpiTile,
  StatusBadge,
  TooltipHint,
} from "./primitives";
import { useWorkspace } from "../lib/workspaceContext";
import {
  fetchCorpus as apiFetchCorpus,
  fetchCorpusEnergy as apiFetchCorpusEnergy,
  fetchDict as apiFetchDict,
  injectSeed as apiInjectSeed,
  minimizeCorpus as apiMinimizeCorpus,
  saveDict as apiSaveDict,
} from "../lib/api";

export interface TargetSpec {
  id: string;
  name: string;
  lane?: string;
  language?: string;
}

export interface CorpusViewProps {
  targets: TargetSpec[];
  isReplay: boolean;
}

interface SeedRow {
  filename: string;
  lane: string;
  size_bytes: number;
  entropy_bits: number;
  sha256: string;
  preview: string;
}

interface SeedPage {
  seeds: SeedRow[];
  total: number;
}

interface EnergyEntry {
  filename: string;
  tier: "HOT" | "WARM" | "COLD" | "PRUNE";
  energy_score: number;
  entropy_bits: number;
  size_bytes: number;
}

interface EnergySummary {
  total: number;
  unique: number;
  hot: number;
  prune: number;
}

interface EnergyResult {
  summary: EnergySummary;
  entries: EnergyEntry[];
}

interface MinimizeResult {
  before: number;
  after: number;
}

interface SyncEventDetail {
  fromLane?: string;
  toLane?: string;
  count?: number;
  filename?: string;
  timestamp?: string;
}

interface SyncLogEntry {
  id: string;
  fromLane: string;
  toLane: string;
  count: number;
  timestamp: string;
}

type StatusTone = "info" | "ok" | "warn" | "err";

interface StatusMessage {
  tone: StatusTone;
  text: string;
}

interface RawSeed {
  id?: string;
  name?: string;
  filename?: string;
  lane?: string;
  size_bytes?: number;
  size?: number;
  sha256?: string;
  entropy?: number;
  entropy_bits?: number;
  ascii_preview?: string;
  preview?: string;
}

interface RawSeedPage {
  seeds?: RawSeed[];
  total?: number;
}

interface RawEnergyEntry {
  filename?: string;
  name?: string;
  tier?: string;
  energy_score?: number;
  energy?: number;
  entropy_bits?: number;
  entropy?: number;
  size_bytes?: number;
  size?: number;
}

interface RawEnergyResult {
  total_seeds?: number;
  unique_seeds?: number;
  hot_count?: number;
  prune_count?: number;
  entries?: RawEnergyEntry[];
  summary?: Partial<EnergySummary>;
}

interface RawMinimizeResult {
  before_count?: number;
  original_count?: number;
  after_count?: number;
  minimized_count?: number;
  before?: number;
  after?: number;
}

interface RawDictResult {
  content?: string;
  dict?: string;
  text?: string;
}

const PAGE_SIZE = 25;
const MAX_SEED_BYTES = 2 * 1024 * 1024;
const SYNC_EVENT_NAME = "corpus_sync_event";

const STATUS_TONE_CLASS: Record<StatusTone, string> = {
  info: "border-[var(--status-info)] text-[var(--status-info)]",
  ok: "border-[var(--status-ok)] text-[var(--status-ok)]",
  warn: "border-[var(--status-warn)] text-[var(--status-warn)]",
  err: "border-[var(--status-err)] text-[var(--status-err)]",
};

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  const units = ["KiB", "MiB", "GiB"];
  let value = bytes / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[unitIndex]}`;
}

function toSafeAsciiPreview(raw: string, maxLength = 48): string {
  const cleaned = raw
    .replace(/[^\x20-\x7E]/g, ".")
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length <= maxLength) {
    return cleaned;
  }
  return `${cleaned.slice(0, maxLength)}...`;
}

function entropyToneColor(entropyBits: number): string {
  if (entropyBits >= 6) {
    return "var(--accent-primary)";
  }
  if (entropyBits >= 3.5) {
    return "var(--data-coverage)";
  }
  return "var(--data-execs)";
}

function tierTone(tier: EnergyEntry["tier"]): "err" | "warn" | "info" | "idle" {
  switch (tier) {
    case "HOT":
      return "err";
    case "WARM":
      return "warn";
    case "COLD":
      return "info";
    default:
      return "idle";
  }
}

function validateDictionaryLine(line: string): boolean {
  const trimmed = line.trim();
  if (trimmed.length === 0) {
    return true;
  }
  if (trimmed.startsWith("#")) {
    return true;
  }
  return /^[A-Za-z0-9_.-]+="[^"]*"$/.test(trimmed);
}

function normalizeTier(raw: string | undefined): EnergyEntry["tier"] {
  const upper = (raw ?? "").toUpperCase();
  if (upper === "HOT" || upper === "WARM" || upper === "COLD" || upper === "PRUNE") {
    return upper;
  }
  return "COLD";
}

function encodeUtf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

async function fetchCorpusEnergy(targetId: string): Promise<EnergyResult> {
  const payload = (await apiFetchCorpusEnergy(targetId)) as RawEnergyResult;
  const rawEntries = Array.isArray(payload.entries) ? payload.entries : [];
  const entries: EnergyEntry[] = rawEntries.map((entry) => ({
    filename: entry.filename ?? entry.name ?? "",
    tier: normalizeTier(entry.tier),
    energy_score: entry.energy_score ?? entry.energy ?? 0,
    entropy_bits: entry.entropy_bits ?? entry.entropy ?? 0,
    size_bytes: entry.size_bytes ?? entry.size ?? 0,
  }));
  const summary: EnergySummary = {
    total: payload.total_seeds ?? payload.summary?.total ?? entries.length,
    unique: payload.unique_seeds ?? payload.summary?.unique ?? entries.length,
    hot:
      payload.hot_count ??
      payload.summary?.hot ??
      entries.filter((e) => e.tier === "HOT").length,
    prune:
      payload.prune_count ??
      payload.summary?.prune ??
      entries.filter((e) => e.tier === "PRUNE").length,
  };
  return { summary, entries };
}

async function minimizeCorpus(targetId: string): Promise<MinimizeResult> {
  const payload = (await apiMinimizeCorpus(targetId)) as RawMinimizeResult;
  return {
    before: payload.before_count ?? payload.original_count ?? payload.before ?? 0,
    after: payload.after_count ?? payload.minimized_count ?? payload.after ?? 0,
  };
}

async function injectSeed(
  targetId: string,
  filename: string,
  payload: string,
): Promise<void> {
  const contentB64 = encodeUtf8ToBase64(payload);
  await apiInjectSeed(targetId, filename, contentB64);
}

async function saveDict(targetId: string, content: string): Promise<void> {
  await apiSaveDict(targetId, content);
}

async function fetchSeedPage(
  targetId: string,
  page: number,
): Promise<SeedPage> {
  const payload = (await apiFetchCorpus(
    targetId,
    page * PAGE_SIZE,
    PAGE_SIZE,
  )) as RawSeedPage;
  const rawSeeds = Array.isArray(payload.seeds) ? payload.seeds : [];
  const seeds: SeedRow[] = rawSeeds.map((seed) => ({
    filename: seed.name ?? seed.filename ?? seed.id ?? "",
    lane: seed.lane ?? "",
    size_bytes: seed.size_bytes ?? seed.size ?? 0,
    sha256: seed.sha256 ?? "",
    entropy_bits: seed.entropy ?? seed.entropy_bits ?? 0,
    preview: seed.ascii_preview ?? seed.preview ?? "",
  }));
  return {
    seeds,
    total: payload.total ?? seeds.length,
  };
}

async function fetchDictContent(targetId: string): Promise<string> {
  const payload = (await apiFetchDict(targetId)) as RawDictResult | string;
  if (typeof payload === "string") {
    return payload;
  }
  return payload.content ?? payload.dict ?? payload.text ?? "";
}

export function CorpusView({ targets, isReplay }: CorpusViewProps) {
  const {
    selectedTargetId,
    setSelectedTargetId,
    corpusJump,
    jumpToSynthesis,
    clearJumps,
  } = useWorkspace();

  const [activeTargetId, setActiveTargetId] = useState<string>(
    selectedTargetId ?? targets[0]?.id ?? "",
  );
  const [page, setPage] = useState<number>(0);
  const [seedPage, setSeedPage] = useState<SeedPage>({ seeds: [], total: 0 });
  const [seedsLoading, setSeedsLoading] = useState<boolean>(false);
  const [status, setStatus] = useState<StatusMessage | null>(null);

  const [energyResult, setEnergyResult] = useState<EnergyResult | null>(null);
  const [energyLoading, setEnergyLoading] = useState<boolean>(false);
  const [minimizeResult, setMinimizeResult] = useState<MinimizeResult | null>(
    null,
  );
  const [minimizeLoading, setMinimizeLoading] = useState<boolean>(false);

  const [highlightFilenames, setHighlightFilenames] = useState<Set<string>>(
    new Set(),
  );
  const [showJumpBanner, setShowJumpBanner] = useState<boolean>(false);

  const [injectFilename, setInjectFilename] = useState<string>("");
  const [injectPayload, setInjectPayload] = useState<string>("");
  const [injectLoading, setInjectLoading] = useState<boolean>(false);
  const [dragActive, setDragActive] = useState<boolean>(false);

  const [dictText, setDictText] = useState<string>("");
  const [dictSaving, setDictSaving] = useState<boolean>(false);
  const [dictLoadedTargetId, setDictLoadedTargetId] = useState<string>("");

  const [syncLog, setSyncLog] = useState<SyncLogEntry[]>([]);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const activeTarget = useMemo(
    () => targets.find((target) => target.id === activeTargetId) ?? null,
    [targets, activeTargetId],
  );

  useEffect(() => {
    if (selectedTargetId && selectedTargetId !== activeTargetId) {
      setActiveTargetId(selectedTargetId);
    }
  }, [selectedTargetId, activeTargetId]);

  useEffect(() => {
    if (!activeTargetId && targets.length > 0) {
      setActiveTargetId(targets[0].id);
    }
  }, [activeTargetId, targets]);

  useEffect(() => {
    if (!corpusJump) {
      return;
    }
    setActiveTargetId(corpusJump.targetId);
    setPage(0);
    setHighlightFilenames(new Set(corpusJump.highlightFilenames));
    setShowJumpBanner(true);
    clearJumps();
  }, [corpusJump, clearJumps]);

  const loadSeeds = useCallback(async (targetId: string, nextPage: number) => {
    if (!targetId) {
      setSeedPage({ seeds: [], total: 0 });
      return;
    }
    setSeedsLoading(true);
    try {
      const result = await fetchSeedPage(targetId, nextPage);
      setSeedPage(result);
    } catch (error) {
      setStatus({
        tone: "err",
        text:
          error instanceof Error ? error.message : "Unable to load seed page.",
      });
    } finally {
      setSeedsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSeeds(activeTargetId, page);
  }, [activeTargetId, page, loadSeeds]);

  useEffect(() => {
    if (!activeTargetId || dictLoadedTargetId === activeTargetId) {
      return;
    }
    let cancelled = false;
    const loadDict = async () => {
      try {
        const content = await fetchDictContent(activeTargetId);
        if (!cancelled) {
          setDictText(content);
          setDictLoadedTargetId(activeTargetId);
        }
      } catch {
        if (!cancelled) {
          setDictLoadedTargetId(activeTargetId);
        }
      }
    };
    void loadDict();
    return () => {
      cancelled = true;
    };
  }, [activeTargetId, dictLoadedTargetId]);

  useEffect(() => {
    const handleSync = (event: Event) => {
      const custom = event as CustomEvent<SyncEventDetail>;
      const detail = custom.detail ?? {};
      const fromLane = detail.fromLane ?? "unknown";
      const toLane = detail.toLane ?? "unknown";
      const count = detail.count ?? 1;
      const timestamp = detail.timestamp ?? new Date().toISOString();
      setSyncLog((previous) => [
        {
          id: `${timestamp}-${fromLane}-${toLane}-${previous.length}`,
          fromLane,
          toLane,
          count,
          timestamp,
        },
        ...previous,
      ]);
    };

    document.addEventListener(SYNC_EVENT_NAME, handleSync);
    return () => {
      document.removeEventListener(SYNC_EVENT_NAME, handleSync);
    };
  }, []);

  const handleTargetChange = (nextTargetId: string) => {
    setActiveTargetId(nextTargetId);
    setSelectedTargetId(nextTargetId);
    setPage(0);
    setEnergyResult(null);
    setMinimizeResult(null);
    setHighlightFilenames(new Set());
    setShowJumpBanner(false);
  };

  const handleRankEnergy = async () => {
    if (!activeTargetId) {
      return;
    }
    setEnergyLoading(true);
    try {
      const result = await fetchCorpusEnergy(activeTargetId);
      setEnergyResult(result);
      setStatus({
        tone: "ok",
        text: `Ranked ${result.entries.length} seeds by energy.`,
      });
    } catch (error) {
      setStatus({
        tone: "err",
        text:
          error instanceof Error
            ? error.message
            : "Unable to rank seed energy.",
      });
    } finally {
      setEnergyLoading(false);
    }
  };

  const handleMinimize = async () => {
    if (!activeTargetId || isReplay) {
      return;
    }
    setMinimizeLoading(true);
    try {
      const result = await minimizeCorpus(activeTargetId);
      setMinimizeResult(result);
      setStatus({
        tone: "ok",
        text: `Corpus minimized from ${result.before} to ${result.after} seeds.`,
      });
      setPage(0);
      void loadSeeds(activeTargetId, 0);
    } catch (error) {
      setStatus({
        tone: "err",
        text:
          error instanceof Error
            ? error.message
            : "Unable to minimize corpus.",
      });
    } finally {
      setMinimizeLoading(false);
    }
  };

  const handleOpenSynthesis = () => {
    if (!activeTargetId) {
      return;
    }
    jumpToSynthesis({ targetId: activeTargetId });
  };

  const handleFilePicked = (file: File) => {
    if (file.size > MAX_SEED_BYTES) {
      setStatus({
        tone: "warn",
        text: `File exceeds the 2 MiB seed limit (${formatBytes(file.size)}).`,
      });
      return;
    }
    setInjectFilename(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      setInjectPayload(text);
    };
    reader.onerror = () => {
      setStatus({ tone: "err", text: "Unable to read the selected file." });
    };
    reader.readAsText(file);
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragActive(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      handleFilePicked(file);
    }
  };

  const handleDragOver = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragActive(true);
  };

  const handleDragLeave = () => {
    setDragActive(false);
  };

  const handleInject = async () => {
    if (!activeTargetId) {
      return;
    }
    if (injectFilename.trim().length === 0) {
      setStatus({ tone: "warn", text: "Enter a filename before injecting." });
      return;
    }
    const byteLength = new TextEncoder().encode(injectPayload).length;
    if (byteLength > MAX_SEED_BYTES) {
      setStatus({
        tone: "warn",
        text: `Payload exceeds the 2 MiB limit (${formatBytes(byteLength)}).`,
      });
      return;
    }
    setInjectLoading(true);
    try {
      await injectSeed(activeTargetId, injectFilename.trim(), injectPayload);
      setStatus({
        tone: "ok",
        text: `Injected seed ${injectFilename.trim()}.`,
      });
      setInjectFilename("");
      setInjectPayload("");
      setPage(0);
      void loadSeeds(activeTargetId, 0);
    } catch (error) {
      setStatus({
        tone: "err",
        text:
          error instanceof Error ? error.message : "Unable to inject seed.",
      });
    } finally {
      setInjectLoading(false);
    }
  };

  const handleSaveDict = async () => {
    if (!activeTargetId) {
      return;
    }
    setDictSaving(true);
    try {
      await saveDict(activeTargetId, dictText);
      setStatus({ tone: "ok", text: "Dictionary saved." });
    } catch (error) {
      setStatus({
        tone: "err",
        text:
          error instanceof Error
            ? error.message
            : "Unable to save dictionary.",
      });
    } finally {
      setDictSaving(false);
    }
  };

  const injectByteLength = useMemo(
    () => new TextEncoder().encode(injectPayload).length,
    [injectPayload],
  );

  const dictLines = useMemo(() => dictText.split("\n"), [dictText]);
  const dictInvalidLines = useMemo(
    () =>
      dictLines.reduce<number[]>((acc, line, index) => {
        if (!validateDictionaryLine(line)) {
          acc.push(index + 1);
        }
        return acc;
      }, []),
    [dictLines],
  );

  const totalPages = Math.max(1, Math.ceil(seedPage.total / PAGE_SIZE));
  const canPrev = page > 0;
  const canNext = page + 1 < totalPages;

  const highlightedRowIds = useMemo(() => {
    const ids = new Set<string>();
    for (const seed of seedPage.seeds) {
      if (highlightFilenames.has(seed.filename)) {
        ids.add(seed.filename);
      }
    }
    return ids;
  }, [seedPage.seeds, highlightFilenames]);

  const seedColumns = useMemo<ColumnDef<SeedRow, unknown>[]>(
    () => [
      {
        id: "filename",
        accessorKey: "filename",
        header: "Filename",
        cell: ({ row }) => {
          const isNew = highlightFilenames.has(row.original.filename);
          return (
            <div className="flex items-center gap-2">
              {isNew ? (
                <span
                  aria-hidden="true"
                  className="h-4 w-0.5 shrink-0 rounded-full"
                  style={{ backgroundColor: "var(--data-coverage)" }}
                />
              ) : null}
              <span className="truncate font-mono text-[11px] text-[var(--text-primary)]">
                {row.original.filename}
              </span>
              {isNew ? <StatusBadge tone="ok">New</StatusBadge> : null}
            </div>
          );
        },
      },
      {
        id: "lane",
        accessorKey: "lane",
        header: "Lane",
        cell: ({ row }) => (
          <StatusBadge tone="info">{row.original.lane}</StatusBadge>
        ),
      },
      {
        id: "size_bytes",
        accessorKey: "size_bytes",
        header: "Size",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-secondary)]">
            {formatBytes(row.original.size_bytes)}
          </span>
        ),
      },
      {
        id: "entropy_bits",
        accessorKey: "entropy_bits",
        header: "Entropy",
        cell: ({ row }) => {
          const entropy = row.original.entropy_bits;
          const pct = Math.max(0, Math.min(100, (entropy / 8) * 100));
          return (
            <div className="flex items-center gap-2">
              <div className="h-1.5 w-16 overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                <div
                  className="h-full rounded-full"
                  style={{
                    width: `${pct}%`,
                    backgroundColor: entropyToneColor(entropy),
                  }}
                />
              </div>
              <span className="font-mono-num tabular-nums text-[var(--text-secondary)]">
                {entropy.toFixed(2)}
              </span>
            </div>
          );
        },
      },
      {
        id: "sha256",
        accessorKey: "sha256",
        header: "SHA-256",
        cell: ({ row }) => (
          <CopyChip
            value={row.original.sha256}
            displayValue={row.original.sha256.slice(0, 12)}
          />
        ),
      },
      {
        id: "preview",
        accessorKey: "preview",
        header: "Preview",
        cell: ({ row }) => (
          <span className="block max-w-56 truncate font-mono text-[11px] text-[var(--text-muted)]">
            {toSafeAsciiPreview(row.original.preview)}
          </span>
        ),
      },
    ],
    [highlightFilenames],
  );

  const energyColumns = useMemo<ColumnDef<EnergyEntry, unknown>[]>(
    () => [
      {
        id: "filename",
        accessorKey: "filename",
        header: "Filename",
        cell: ({ row }) => (
          <span className="truncate font-mono text-[11px] text-[var(--text-primary)]">
            {row.original.filename}
          </span>
        ),
      },
      {
        id: "tier",
        accessorKey: "tier",
        header: "Tier",
        cell: ({ row }) => (
          <StatusBadge tone={tierTone(row.original.tier)}>
            {row.original.tier}
          </StatusBadge>
        ),
      },
      {
        id: "energy_score",
        accessorKey: "energy_score",
        header: "Energy",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-primary)]">
            {row.original.energy_score.toFixed(2)}
          </span>
        ),
      },
      {
        id: "entropy_bits",
        accessorKey: "entropy_bits",
        header: "Entropy",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-secondary)]">
            {row.original.entropy_bits.toFixed(2)}
          </span>
        ),
      },
      {
        id: "size_bytes",
        accessorKey: "size_bytes",
        header: "Size",
        cell: ({ row }) => (
          <span className="font-mono-num tabular-nums text-[var(--text-secondary)]">
            {formatBytes(row.original.size_bytes)}
          </span>
        ),
      },
    ],
    [],
  );

  const syncChartOption = useMemo<EChartsOption>(() => {
    const laneTotals = new Map<string, number>();
    for (const entry of syncLog) {
      const key = `${entry.fromLane} to ${entry.toLane}`;
      laneTotals.set(key, (laneTotals.get(key) ?? 0) + entry.count);
    }
    const labels = Array.from(laneTotals.keys());
    const values = labels.map((label) => laneTotals.get(label) ?? 0);

    const textColor = readCssToken("--text-secondary", "currentColor");
    const gridColor = readCssToken("--border-subtle", "currentColor");
    const barColor = readCssToken("--data-coverage", "currentColor");

    return {
      grid: { left: 8, right: 8, top: 16, bottom: 24, containLabel: true },
      xAxis: {
        type: "category",
        data: labels,
        axisLabel: { color: textColor, fontSize: 10 },
        axisLine: { lineStyle: { color: gridColor } },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: textColor, fontSize: 10 },
        splitLine: { lineStyle: { color: gridColor } },
      },
      tooltip: {
        trigger: "axis",
        formatter: (params: unknown) => {
          const list = Array.isArray(params) ? params : [params];
          const first = list[0] as { name?: string; value?: number } | undefined;
          const name = escapeTooltipHtml(String(first?.name ?? ""));
          const value = escapeTooltipHtml(String(first?.value ?? 0));
          return `${name}: ${value} seeds`;
        },
      },
      series: [
        {
          type: "bar",
          data: values,
          itemStyle: { color: barColor, borderRadius: [3, 3, 0, 0] },
          barMaxWidth: 28,
        },
      ],
    };
  }, [syncLog]);

  const minimizeDelta = useMemo(() => {
    if (!minimizeResult) {
      return null;
    }
    const { before, after } = minimizeResult;
    const reduction =
      before > 0 ? Math.max(0, ((before - after) / before) * 100) : 0;
    return { before, after, reduction };
  }, [minimizeResult]);

  return (
    <div className="flex h-full flex-col">
      <ContextStrip tabId="corpus" />

      <div className="flex-1 overflow-auto p-4">
        <div className="flex flex-col gap-4">
          {showJumpBanner ? (
            <div
              className="flex items-center justify-between gap-3 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2"
              style={{ borderLeft: "2px solid var(--data-coverage)" }}
            >
              <p className="text-[12px] text-[var(--text-secondary)]">
                Showing newly synthesized seeds
              </p>
              <button
                type="button"
                aria-label="Dismiss synthesized seeds banner"
                onClick={() => {
                  setShowJumpBanner(false);
                  setHighlightFilenames(new Set());
                }}
                className="inline-flex h-6 w-6 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
              >
                <X size={13} strokeWidth={1.8} aria-hidden="true" />
              </button>
            </div>
          ) : null}

          {status ? (
            <div
              role="status"
              className={`flex items-center justify-between gap-3 rounded-lg border bg-[var(--bg-surface)] px-3 py-2 text-[12px] ${STATUS_TONE_CLASS[status.tone]}`}
            >
              <span>{status.text}</span>
              <button
                type="button"
                aria-label="Dismiss status message"
                onClick={() => setStatus(null)}
                className="inline-flex h-6 w-6 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
              >
                <X size={13} strokeWidth={1.8} aria-hidden="true" />
              </button>
            </div>
          ) : null}

          <GlassCard compact>
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-2">
                <span className="text-[11px] uppercase tracking-wide text-[var(--text-muted)]">
                  Target
                </span>
                <Select.Root
                  value={activeTargetId}
                  onValueChange={handleTargetChange}
                >
                  <Select.Trigger
                    aria-label="Select target"
                    className="min-w-40"
                  />
                  <Select.Content>
                    {targets.map((target) => (
                      <Select.Item key={target.id} value={target.id}>
                        {target.name}
                      </Select.Item>
                    ))}
                  </Select.Content>
                </Select.Root>
              </div>

              <StatusBadge tone="info">
                {seedPage.total} seeds
              </StatusBadge>

              <div className="ml-auto flex flex-wrap items-center gap-2">
                <TooltipHint helpKey="seed_energy">
                  <button
                    type="button"
                    onClick={() => {
                      void handleRankEnergy();
                    }}
                    disabled={energyLoading || !activeTargetId}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    <Flame size={13} strokeWidth={1.8} aria-hidden="true" />
                    {energyLoading ? "Ranking..." : "Rank Seed Energy"}
                  </button>
                </TooltipHint>

                <TooltipHint helpKey="corpus_minimize">
                  <button
                    type="button"
                    onClick={() => {
                      void handleMinimize();
                    }}
                    disabled={minimizeLoading || isReplay || !activeTargetId}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    <Minimize2 size={13} strokeWidth={1.8} aria-hidden="true" />
                    {minimizeLoading ? "Minimizing..." : "Minimize Corpus"}
                  </button>
                </TooltipHint>

                <TooltipHint helpKey="branch_magic">
                  <button
                    type="button"
                    onClick={handleOpenSynthesis}
                    disabled={!activeTargetId}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    <Sparkles size={13} strokeWidth={1.8} aria-hidden="true" />
                    Open Seed Synthesis
                  </button>
                </TooltipHint>
              </div>
            </div>

            {minimizeDelta ? (
              <div className="mt-3 flex items-center gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2 text-[12px] text-[var(--text-secondary)]">
                <span className="font-mono-num tabular-nums">
                  {minimizeDelta.before} to {minimizeDelta.after}
                </span>
                <span className="text-[var(--text-muted)]">
                  ({minimizeDelta.reduction.toFixed(1)} percent reduction)
                </span>
              </div>
            ) : null}
          </GlassCard>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <div className="flex flex-col gap-4 xl:col-span-7">
              <GlassCard
                title="Seed Browser"
                helpKey="corpus_count"
                subtitle={`Page ${page + 1} of ${totalPages}`}
                action={
                  <button
                    type="button"
                    onClick={() => {
                      void loadSeeds(activeTargetId, page);
                    }}
                    disabled={seedsLoading || !activeTargetId}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    <RefreshCw size={12} strokeWidth={1.8} aria-hidden="true" />
                    Reload
                  </button>
                }
              >
                <DataTable<SeedRow>
                  data={seedPage.seeds}
                  columns={seedColumns}
                  getRowId={(row) => row.filename}
                  highlightedRowIds={highlightedRowIds}
                  emptyTitle="No seeds in this corpus"
                  emptyDescription="Inject a seed or run Seed Synthesis to populate the corpus."
                />

                <div className="mt-3 flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => setPage((current) => Math.max(0, current - 1))}
                    disabled={!canPrev || seedsLoading}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    <ArrowLeft size={13} strokeWidth={1.8} aria-hidden="true" />
                    Prev
                  </button>
                  <span className="font-mono-num text-[11px] tabular-nums text-[var(--text-muted)]">
                    {page + 1} / {totalPages}
                  </span>
                  <button
                    type="button"
                    onClick={() => setPage((current) => current + 1)}
                    disabled={!canNext || seedsLoading}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    Next
                    <ArrowRight size={13} strokeWidth={1.8} aria-hidden="true" />
                  </button>
                </div>
              </GlassCard>

              <GlassCard
                title="Seed Energy Ranking"
                helpKey="seed_energy"
                subtitle="Ranked mutation effort per seed"
              >
                {energyResult ? (
                  <div className="flex flex-col gap-3">
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                      <KpiTile
                        label="Total"
                        value={energyResult.summary.total}
                      />
                      <KpiTile
                        label="Unique"
                        value={energyResult.summary.unique}
                      />
                      <KpiTile
                        label="Hot"
                        value={energyResult.summary.hot}
                        tone="err"
                      />
                      <KpiTile
                        label="Prune"
                        value={energyResult.summary.prune}
                        tone="warn"
                      />
                    </div>
                    <DataTable<EnergyEntry>
                      data={energyResult.entries}
                      columns={energyColumns}
                      getRowId={(row) => row.filename}
                      emptyTitle="No ranked seeds"
                      emptyDescription="Run Rank Seed Energy to score the corpus."
                    />
                  </div>
                ) : (
                  <EmptyState
                    icon={<Flame size={18} strokeWidth={1.8} aria-hidden="true" />}
                    title="No energy ranking yet"
                    description="Run Rank Seed Energy to score each seed and see which ones deserve more mutation effort."
                  />
                )}
              </GlassCard>
            </div>

            <div className="flex flex-col gap-4 xl:col-span-5">
              <GlassCard
                title="Manual Seed Injector"
                helpKey="corpus_count"
                subtitle="Add a seed by file or by hand"
              >
                <div className="flex flex-col gap-3">
                  <div
                    onDrop={handleDrop}
                    onDragOver={handleDragOver}
                    onDragLeave={handleDragLeave}
                    className={`flex flex-col items-center justify-center gap-1.5 rounded-lg border border-dashed px-3 py-4 text-center transition-colors ${
                      dragActive
                        ? "border-[var(--accent-primary)] bg-[var(--bg-elevated)]"
                        : "border-[var(--border-subtle)] bg-[var(--bg-surface)]"
                    }`}
                  >
                    <FileUp
                      size={18}
                      strokeWidth={1.8}
                      aria-hidden="true"
                      className="text-[var(--text-muted)]"
                    />
                    <p className="text-[12px] text-[var(--text-secondary)]">
                      Drop a seed file here or
                    </p>
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                    >
                      <Upload size={12} strokeWidth={1.8} aria-hidden="true" />
                      Choose file
                    </button>
                    <input
                      ref={fileInputRef}
                      type="file"
                      className="hidden"
                      onChange={(event: ChangeEvent<HTMLInputElement>) => {
                        const file = event.target.files?.[0];
                        if (file) {
                          handleFilePicked(file);
                        }
                        event.target.value = "";
                      }}
                    />
                  </div>

                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] uppercase tracking-wide text-[var(--text-muted)]">
                      Filename
                    </span>
                    <input
                      type="text"
                      value={injectFilename}
                      onChange={(event) => setInjectFilename(event.target.value)}
                      placeholder="seed_001.bin"
                      className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono text-[12px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                    />
                  </label>

                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] uppercase tracking-wide text-[var(--text-muted)]">
                      Payload
                    </span>
                    <textarea
                      value={injectPayload}
                      onChange={(event) => setInjectPayload(event.target.value)}
                      rows={5}
                      placeholder="Paste seed bytes as text"
                      className="resize-y rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono text-[12px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                    />
                  </label>

                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`font-mono-num text-[11px] tabular-nums ${
                        injectByteLength > MAX_SEED_BYTES
                          ? "text-[var(--status-err)]"
                          : "text-[var(--text-muted)]"
                      }`}
                    >
                      {formatBytes(injectByteLength)} / 2 MiB
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        void handleInject();
                      }}
                      disabled={injectLoading || !activeTargetId}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                    >
                      <Upload size={13} strokeWidth={1.8} aria-hidden="true" />
                      {injectLoading ? "Injecting..." : "Inject Seed"}
                    </button>
                  </div>
                </div>
              </GlassCard>

              <GlassCard
                title="Dictionary Editor"
                helpKey="fuzz_dict"
                subtitle="fuzz.dict tokens for the fuzzer"
              >
                <div className="flex flex-col gap-3">
                  <textarea
                    value={dictText}
                    onChange={(event) => setDictText(event.target.value)}
                    rows={8}
                    spellCheck={false}
                    placeholder={'# comment\nmagic="\\x7fELF"'}
                    className="resize-y rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono text-[12px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  />

                  <div className="flex items-center justify-between gap-2">
                    <div className="flex flex-col gap-0.5">
                      <span className="font-mono-num text-[11px] tabular-nums text-[var(--text-muted)]">
                        {dictLines.length} lines
                      </span>
                      {dictInvalidLines.length > 0 ? (
                        <span className="font-mono-num text-[11px] tabular-nums text-[var(--status-warn)]">
                          Invalid lines: {dictInvalidLines.join(", ")}
                        </span>
                      ) : (
                        <span className="text-[11px] text-[var(--status-ok)]">
                          Syntax valid
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        void handleSaveDict();
                      }}
                      disabled={
                        dictSaving ||
                        !activeTargetId ||
                        dictInvalidLines.length > 0
                      }
                      className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                    >
                      <Save size={13} strokeWidth={1.8} aria-hidden="true" />
                      {dictSaving ? "Saving..." : "Save Dictionary"}
                    </button>
                  </div>
                </div>
              </GlassCard>

              <GlassCard
                title="Ensemble Sync Flow"
                helpKey="corpus_sync"
                subtitle="Cross-lane seed transfers"
              >
                {syncLog.length === 0 ? (
                  <EmptyState
                    icon={
                      <BookOpen size={18} strokeWidth={1.8} aria-hidden="true" />
                    }
                    title="No sync events yet"
                    description="Cross-lane seed transfers will appear here as workers share new seeds."
                  />
                ) : (
                  <div className="flex flex-col gap-3">
                    <TokenEChart option={syncChartOption} height={190} />
                    <ul className="flex max-h-40 flex-col gap-1 overflow-auto">
                      {syncLog.map((entry) => (
                        <li
                          key={entry.id}
                          className="flex items-center justify-between gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-[11px]"
                        >
                          <span className="font-mono text-[var(--text-secondary)]">
                            {entry.fromLane} to {entry.toLane}
                          </span>
                          <span className="font-mono-num tabular-nums text-[var(--text-muted)]">
                            {entry.count} seeds
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </GlassCard>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default CorpusView;
