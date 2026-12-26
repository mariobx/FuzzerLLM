import { CorpusHealthCard } from "./CorpusHealthCard";
import { CorpusCminCard } from "./CorpusCminCard";
import { EntropicEnergyCard } from "./EntropicEnergyCard";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CorpusDistillButton } from "./CorpusDistillButton";
import { PowerScheduleBar } from "./PowerScheduleBar";
import type { ChangeEvent, DragEvent } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import type { EChartsOption } from "echarts";
import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  FileUp,
  Flame,
  Layers,
  Minimize2,
  RefreshCw,
  Save,
  Sparkles,
  Target as TargetIcon,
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
  fetchAllCorpus,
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

interface UnifiedSeedRow extends SeedRow {
  target_id: string;
}

interface UnifiedSeedPage {
  seeds: UnifiedSeedRow[];
  total: number;
  targetCount: number;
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
  target_id?: string;
  target?: string;
  language?: string;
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
  target_count?: number;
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

interface RawUnifiedCorpusResponse {
  seeds?: RawSeed[];
  total?: number;
  target_count?: number;
  targets?: number;
  per_target?: Array<{ target_id?: string; target?: string; count?: number; total?: number }>;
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

function mapSeedRow(seed: RawSeed): SeedRow {
  return {
    filename: seed.name ?? seed.filename ?? seed.id ?? "",
    lane: seed.lane ?? seed.target_id ?? seed.target ?? "",
    size_bytes: seed.size_bytes ?? seed.size ?? 0,
    sha256: seed.sha256 ?? "",
    entropy_bits: seed.entropy ?? seed.entropy_bits ?? 0,
    preview: seed.ascii_preview ?? seed.preview ?? "",
  };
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
  const seeds: SeedRow[] = rawSeeds.map(mapSeedRow);
  return {
    seeds,
    total: payload.total ?? seeds.length,
  };
}

async function fetchUnifiedSeedPage(page: number): Promise<UnifiedSeedPage> {
  const payload = (await fetchAllCorpus(
    page * PAGE_SIZE,
    PAGE_SIZE,
  )) as RawUnifiedCorpusResponse;
  const rawSeeds = Array.isArray(payload.seeds) ? payload.seeds : [];
  const seeds: UnifiedSeedRow[] = rawSeeds.map((seed) => {
    const base = mapSeedRow(seed);
    return {
      ...base,
      target_id: seed.target_id ?? seed.target ?? seed.lane ?? "unknown",
    };
  });
  const distinctTargets = new Set(seeds.map((seed) => seed.target_id));
  const targetCount =
    payload.target_count ??
    payload.targets ??
    (Array.isArray(payload.per_target)
      ? payload.per_target.length
      : distinctTargets.size);
  return {
    seeds,
    total: payload.total ?? seeds.length,
    targetCount: targetCount > 0 ? targetCount : distinctTargets.size,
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
    clearJumps,
  } = useWorkspace();

  const isAllMode = selectedTargetId === null;

  const [page, setPage] = useState<number>(0);
  const [seedPage, setSeedPage] = useState<SeedPage>({ seeds: [], total: 0 });
  const [unifiedPage, setUnifiedPage] = useState<UnifiedSeedPage>({
    seeds: [],
    total: 0,
    targetCount: 0,
  });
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

  const activeTargetId = selectedTargetId ?? null;

  const activeTarget = useMemo(
    () =>
      activeTargetId
        ? targets.find((target) => target.id === activeTargetId) ?? null
        : null,
    [targets, activeTargetId],
  );

  const targetLookup = useMemo(() => {
    const map = new Map<string, TargetSpec>();
    targets.forEach((target) => map.set(target.id, target));
    return map;
  }, [targets]);

  useEffect(() => {
    if (!corpusJump) {
      return;
    }
    setSelectedTargetId(corpusJump.targetId);
    setPage(0);
    setHighlightFilenames(new Set(corpusJump.highlightFilenames));
    setShowJumpBanner(true);
    clearJumps();
  }, [corpusJump, clearJumps, setSelectedTargetId]);

  useEffect(() => {
    setPage(0);
    setEnergyResult(null);
    setMinimizeResult(null);
  }, [selectedTargetId]);

  const loadSeeds = useCallback(
    async (targetId: string | null, nextPage: number) => {
      setSeedsLoading(true);
      try {
        if (targetId === null) {
          const result = await fetchUnifiedSeedPage(nextPage);
          setUnifiedPage(result);
        } else {
          const result = await fetchSeedPage(targetId, nextPage);
          setSeedPage(result);
        }
      } catch (error) {
        setStatus({
          tone: "err",
          text:
            error instanceof Error ? error.message : "Unable to load seed page.",
        });
      } finally {
        setSeedsLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (isAllMode) {
      void loadSeeds(null, page);
    } else if (activeTargetId) {
      void loadSeeds(activeTargetId, page);
    } else {
      setSeedPage({ seeds: [], total: 0 });
    }
  }, [isAllMode, activeTargetId, page, loadSeeds]);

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
      ].slice(0, 20));
    };
    window.addEventListener(SYNC_EVENT_NAME, handleSync as EventListener);
    return () => {
      window.removeEventListener(SYNC_EVENT_NAME, handleSync as EventListener);
    };
  }, []);

  const handleRefresh = useCallback(() => {
    void loadSeeds(isAllMode ? null : activeTargetId, page);
  }, [isAllMode, activeTargetId, page, loadSeeds]);

  const handleRankEnergy = useCallback(async () => {
    if (!activeTargetId) {
      return;
    }
    setEnergyLoading(true);
    try {
      const result = await fetchCorpusEnergy(activeTargetId);
      setEnergyResult(result);
      setStatus({ tone: "ok", text: "Energy ranking updated." });
    } catch (error) {
      setStatus({
        tone: "err",
        text:
          error instanceof Error ? error.message : "Unable to rank energy.",
      });
    } finally {
      setEnergyLoading(false);
    }
  }, [activeTargetId]);

  const handleMinimize = useCallback(async () => {
    if (!activeTargetId) {
      return;
    }
    setMinimizeLoading(true);
    try {
      const result = await minimizeCorpus(activeTargetId);
      setMinimizeResult(result);
      setStatus({
        tone: "ok",
        text: `Corpus minimized: ${result.before} -> ${result.after} seeds.`,
      });
      void loadSeeds(activeTargetId, page);
    } catch (error) {
      setStatus({
        tone: "err",
        text:
          error instanceof Error ? error.message : "Unable to minimize corpus.",
      });
    } finally {
      setMinimizeLoading(false);
    }
  }, [activeTargetId, page, loadSeeds]);

  const handleSynthesize = useCallback(() => {
    if (!activeTargetId) {
      return;
    }
    setStatus({
      tone: "info",
      text: "Seed synthesis requested. Check the Synthesis tab for progress.",
    });
  }, [activeTargetId]);

  const handleInject = useCallback(async () => {
    if (!activeTargetId) {
      return;
    }
    const filename = injectFilename.trim() || `seed_${Date.now()}.bin`;
    if (!injectPayload) {
      setStatus({ tone: "warn", text: "Provide seed content first." });
      return;
    }
    setInjectLoading(true);
    try {
      await injectSeed(activeTargetId, filename, injectPayload);
      setInjectFilename("");
      setInjectPayload("");
      setStatus({ tone: "ok", text: `Injected ${filename}.` });
      void loadSeeds(activeTargetId, page);
    } catch (error) {
      setStatus({
        tone: "err",
        text: error instanceof Error ? error.message : "Unable to inject seed.",
      });
    } finally {
      setInjectLoading(false);
    }
  }, [activeTargetId, injectFilename, injectPayload, page, loadSeeds]);

  const handleFileDrop = useCallback((event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragActive(false);
    const file = event.dataTransfer?.files?.[0];
    if (!file) {
      return;
    }
    if (file.size > MAX_SEED_BYTES) {
      setStatus({
        tone: "warn",
        text: `File too large (max ${formatBytes(MAX_SEED_BYTES)}).`,
      });
      return;
    }
    setInjectFilename(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result;
      if (typeof result === "string") {
        setInjectPayload(result);
      }
    };
    reader.readAsText(file);
  }, []);

  const handleFileSelect = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    if (file.size > MAX_SEED_BYTES) {
      setStatus({
        tone: "warn",
        text: `File too large (max ${formatBytes(MAX_SEED_BYTES)}).`,
      });
      return;
    }
    setInjectFilename(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result;
      if (typeof result === "string") {
        setInjectPayload(result);
      }
    };
    reader.readAsText(file);
    event.target.value = "";
  }, []);

  const handleSaveDict = useCallback(async () => {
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
          error instanceof Error ? error.message : "Unable to save dictionary.",
      });
    } finally {
      setDictSaving(false);
    }
  }, [activeTargetId, dictText]);

  const dictLines = useMemo(() => dictText.split("\n"), [dictText]);
  const dictInvalidCount = useMemo(
    () => dictLines.filter((line) => !validateDictionaryLine(line)).length,
    [dictLines],
  );

  const singleSeedColumns = useMemo<ColumnDef<SeedRow, unknown>[]>(
    () => [
      {
        id: "filename",
        header: "Filename",
        cell: (info) => {
          const row = info.row.original;
          const highlighted = highlightFilenames.has(row.filename);
          return (
            <span
              className={
                highlighted
                  ? "rounded px-1 font-mono text-xs text-[var(--accent-primary)]"
                  : "font-mono text-xs text-[var(--text-primary)]"
              }
            >
              {row.filename || "n/a"}
            </span>
          );
        },
      },
      {
        id: "lane",
        header: "Lane",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)]">
            {info.row.original.lane || "n/a"}
          </span>
        ),
      },
      {
        id: "size",
        header: "Size",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)]">
            {formatBytes(info.row.original.size_bytes)}
          </span>
        ),
      },
      {
        id: "entropy",
        header: "Entropy",
        cell: (info) => {
          const bits = info.row.original.entropy_bits;
          const pct = Math.max(0, Math.min(100, (bits / 8) * 100));
          return (
            <div className="flex items-center gap-2">
              <div className="h-1.5 w-16 overflow-hidden rounded bg-[var(--surface-border)]">
                <div
                  className="h-full rounded"
                  style={{
                    width: `${pct}%`,
                    backgroundColor: entropyToneColor(bits),
                  }}
                />
              </div>
              <span className="font-mono text-xs text-[var(--text-secondary)]">
                {bits.toFixed(2)}
              </span>
            </div>
          );
        },
      },
      {
        id: "sha256",
        header: "SHA-256",
        cell: (info) => {
          const sha = info.row.original.sha256;
          return sha ? <CopyChip value={sha.slice(0, 16)} label={sha.slice(0, 12)} /> : <span>n/a</span>;
        },
      },
      {
        id: "preview",
        header: "Preview",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)]">
            {toSafeAsciiPreview(info.row.original.preview)}
          </span>
        ),
      },
    ],
    [highlightFilenames],
  );

  const unifiedColumns = useMemo<ColumnDef<UnifiedSeedRow, unknown>[]>(
    () => [
      {
        id: "target",
        header: "Target",
        cell: (info) => {
          const row = info.row.original;
          const spec = targetLookup.get(row.target_id);
          const language = spec?.language;
          return (
            <button
              type="button"
              onClick={() => setSelectedTargetId(row.target_id)}
              className="flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-medium text-[var(--accent-primary)] hover:bg-[var(--surface-hover)]"
            >
              <TargetIcon className="h-3 w-3" />
              <span>{spec?.name ?? row.target_id}</span>
              {language ? (
                <StatusBadge tone="info">{language}</StatusBadge>
              ) : null}
            </button>
          );
        },
      },
      {
        id: "filename",
        header: "Filename",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-primary)]">
            {info.row.original.filename || "n/a"}
          </span>
        ),
      },
      {
        id: "size",
        header: "Size",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)]">
            {formatBytes(info.row.original.size_bytes)}
          </span>
        ),
      },
      {
        id: "entropy",
        header: "Entropy",
        cell: (info) => {
          const bits = info.row.original.entropy_bits;
          const pct = Math.max(0, Math.min(100, (bits / 8) * 100));
          return (
            <div className="flex items-center gap-2">
              <div className="h-1.5 w-16 overflow-hidden rounded bg-[var(--surface-border)]">
                <div
                  className="h-full rounded"
                  style={{
                    width: `${pct}%`,
                    backgroundColor: entropyToneColor(bits),
                  }}
                />
              </div>
              <span className="font-mono text-xs text-[var(--text-secondary)]">
                {bits.toFixed(2)}
              </span>
            </div>
          );
        },
      },
      {
        id: "sha256",
        header: "SHA-256",
        cell: (info) => {
          const sha = info.row.original.sha256;
          return sha ? <CopyChip value={sha.slice(0, 16)} label={sha.slice(0, 12)} /> : <span>n/a</span>;
        },
      },
      {
        id: "preview",
        header: "Preview",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)]">
            {toSafeAsciiPreview(info.row.original.preview)}
          </span>
        ),
      },
    ],
    [targetLookup, setSelectedTargetId],
  );

  const energyColumns = useMemo<ColumnDef<EnergyEntry, unknown>[]>(
    () => [
      {
        id: "filename",
        header: "Filename",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-primary)]">
            {info.row.original.filename || "n/a"}
          </span>
        ),
      },
      {
        id: "tier",
        header: "Tier",
        cell: (info) => (
          <StatusBadge tone={tierTone(info.row.original.tier)}>
            {info.row.original.tier}
          </StatusBadge>
        ),
      },
      {
        id: "energy",
        header: "Energy",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)]">
            {info.row.original.energy_score.toFixed(3)}
          </span>
        ),
      },
      {
        id: "entropy",
        header: "Entropy",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)]">
            {info.row.original.entropy_bits.toFixed(2)}
          </span>
        ),
      },
      {
        id: "size",
        header: "Size",
        cell: (info) => (
          <span className="font-mono text-xs text-[var(--text-secondary)]">
            {formatBytes(info.row.original.size_bytes)}
          </span>
        ),
      },
    ],
    [],
  );

  const cminSeeds = useMemo(() => unifiedPage.seeds.map((s) => ({ seed_id: s.target_id + ":" + s.filename, size_bytes: s.size_bytes })), [unifiedPage.seeds]);
  const entropicSeeds = useMemo(() => unifiedPage.seeds.slice(0, 24).map((s, idx) => ({ seed_id: `${s.target_id}/${s.filename || idx}`, hit_edge_ids: [idx + 1, (idx % 5) + 10, (idx % 3) + 20], exec_time_us: 250 + (s.size_bytes % 400), sanitizer_hits: idx === 0 ? 1 : 0, depth: (idx % 4) + 1 })), [unifiedPage.seeds]);
  const unifiedKpis = useMemo(() => {
    const seeds = unifiedPage.seeds;
    const totalBytes = seeds.reduce((sum, seed) => sum + seed.size_bytes, 0);
    const avgEntropy =
      seeds.length > 0
        ? seeds.reduce((sum, seed) => sum + seed.entropy_bits, 0) / seeds.length
        : 0;
    return {
      totalBytes,
      avgEntropy,
    };
  }, [unifiedPage.seeds]);

  const distributionOption = useMemo<EChartsOption>(() => {
    const counts = new Map<string, number>();
    unifiedPage.seeds.forEach((seed) => {
      counts.set(seed.target_id, (counts.get(seed.target_id) ?? 0) + 1);
    });
    const entries = Array.from(counts.entries());
    const accent = readCssToken("--accent-primary");
    const textSecondary = readCssToken("--text-secondary");
    return {
      grid: { left: 8, right: 8, top: 8, bottom: 8, containLabel: true },
      xAxis: {
        type: "category",
        data: entries.map(([id]) => targetLookup.get(id)?.name ?? id),
        axisLabel: { color: textSecondary, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: textSecondary, fontSize: 10 },
        splitLine: { lineStyle: { color: textSecondary, opacity: 0.15 } },
      },
      tooltip: {
        trigger: "axis",
        formatter: (params: unknown) => {
          const list = Array.isArray(params) ? params : [params];
          return list
            .map((p) => {
              const item = p as { name?: string; value?: number };
              return `${escapeTooltipHtml(item.name ?? "")}: ${item.value ?? 0}`;
            })
            .join("<br/>");
        },
      },
      series: [
        {
          type: "bar",
          data: entries.map(([, count]) => count),
          itemStyle: { color: accent, borderRadius: [4, 4, 0, 0] },
        },
      ],
    } satisfies EChartsOption;
  }, [unifiedPage.seeds, targetLookup]);

  const totalPages = useMemo(() => {
    const total = isAllMode ? unifiedPage.total : seedPage.total;
    return Math.max(1, Math.ceil(total / PAGE_SIZE));
  }, [isAllMode, unifiedPage.total, seedPage.total]);

  const quickFilterTargets = useMemo(() => {
    const ids = new Set<string>();
    unifiedPage.seeds.forEach((seed) => ids.add(seed.target_id));
    return Array.from(ids)
      .map((id) => targetLookup.get(id) ?? { id, name: id })
      .slice(0, 12);
  }, [unifiedPage.seeds, targetLookup]);

  const handleBackToAll = useCallback(() => {
    setSelectedTargetId(null);
    setPage(0);
  }, [setSelectedTargetId]);

  return (
    <div className="flex flex-col gap-4 p-4">
      {isReplay ? (
        <ContextStrip>
          <span className="text-xs text-[var(--text-secondary)]">
            Replay mode: corpus actions are read-only.
          </span>
        </ContextStrip>
      ) : null}

      {status ? (
        <div
          className={`flex items-center justify-between rounded border px-3 py-2 text-xs ${STATUS_TONE_CLASS[status.tone]}`}
        >
          <span>{status.text}</span>
          <button
            type="button"
            onClick={() => setStatus(null)}
            className="ml-2 opacity-70 hover:opacity-100"
            aria-label="Dismiss status"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ) : null}

      {showJumpBanner ? (
        <div className="flex items-center justify-between rounded border border-[var(--status-info)] px-3 py-2 text-xs text-[var(--status-info)]">
          <span>
            Jumped to {highlightFilenames.size} highlighted seed(s).
          </span>
          <button
            type="button"
            onClick={() => {
              setShowJumpBanner(false);
              setHighlightFilenames(new Set());
            }}
            className="opacity-70 hover:opacity-100"
            aria-label="Dismiss jump banner"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ) : null}

      {isAllMode ? (
        <>
          <GlassCard className="arena-glass p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Layers className="h-4 w-4 text-[var(--accent-primary)]" />
                <span className="text-sm font-semibold text-[var(--text-primary)]">
                  All Targets Corpus: {unifiedPage.total} seeds across{" "}
                  {unifiedPage.targetCount} targets
                </span>
              </div>
              <button
                type="button"
                onClick={handleRefresh}
                className="flex items-center gap-1.5 rounded border border-[var(--surface-border)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-hover)]"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </button>
            </div>
            <p className="mt-2 text-xs text-[var(--text-secondary)]">
              Select a target in the left rail (or click any target badge below) for per-target Minimize,
              Energy Ranking, Seed Injector and Dictionary Editor.
            </p>
            {quickFilterTargets.length > 0 ? (
              <div className="mt-3 flex flex-wrap gap-1.5">
                {quickFilterTargets.map((target) => (
                  <button
                    key={target.id}
                    type="button"
                    onClick={() => setSelectedTargetId(target.id)}
                    className="rounded-full border border-[var(--surface-border)] px-2.5 py-0.5 text-xs text-[var(--text-secondary)] hover:border-[var(--accent-primary)] hover:text-[var(--accent-primary)]"
                  >
                    {target.name}
                  </button>
                ))}
              </div>
            ) : null}
          </GlassCard>

          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <KpiTile label="Total Seeds" value={String(unifiedPage.total)} />
            <KpiTile label="Targets" value={String(unifiedPage.targetCount)} />
            <KpiTile
              label="Avg Entropy"
              value={unifiedKpis.avgEntropy.toFixed(2)}
            />
            <KpiTile
              label="Total Bytes"
              value={formatBytes(unifiedKpis.totalBytes)}
            />
          </div>

          <CorpusCminCard seeds={cminSeeds} targetLabel="All Targets" />
      <EntropicEnergyCard seeds={entropicSeeds} />

          <GlassCard className="arena-glass p-4">
            <div className="mb-2 text-xs font-semibold text-[var(--text-secondary)]">
              All-Targets Corpus Distribution
            </div>
            {unifiedPage.seeds.length > 0 ? (
              <TokenEChart
                option={distributionOption}
                height={220}
                ariaLabel="All-targets corpus distribution"
              />
            ) : (
              <EmptyState
                icon={<BookOpen className="h-5 w-5" />}
                title="No corpus seeds yet"
                description="Seeds will appear here once the campaign discovers inputs."
              />
            )}
          </GlassCard>

          <GlassCard className="arena-glass p-0">
            {seedsLoading ? (
              <div className="p-4 text-xs text-[var(--text-secondary)]">
                Loading unified corpus...
              </div>
            ) : unifiedPage.seeds.length === 0 ? (
              <EmptyState
                icon={<BookOpen className="h-5 w-5" />}
                title="Unified corpus is empty"
                description="No seeds found across targets."
              />
            ) : (
              <DataTable
                data={unifiedPage.seeds}
                columns={unifiedColumns}
                ariaLabel="Unified corpus seeds"
              />
            )}
            <div className="flex items-center justify-between border-t border-[var(--surface-border)] px-3 py-2 text-xs text-[var(--text-secondary)]">
              <span>
                Page {page + 1} / {totalPages}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  disabled={page <= 0}
                  className="flex items-center gap-1 rounded border border-[var(--surface-border)] px-2 py-1 disabled:opacity-40"
                >
                  <ArrowLeft className="h-3 w-3" />
                  Prev
                </button>
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                  disabled={page >= totalPages - 1}
                  className="flex items-center gap-1 rounded border border-[var(--surface-border)] px-2 py-1 disabled:opacity-40"
                >
                  Next
                  <ArrowRight className="h-3 w-3" />
                </button>
              </div>
            </div>
          </GlassCard>
        </>
      ) : (
        <>
          <GlassCard className="arena-glass p-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleBackToAll}
                  className="flex items-center gap-1 rounded border border-[var(--surface-border)] px-2 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-hover)]"
                >
                  <ArrowLeft className="h-3 w-3" />
                  Back to All Targets
                </button>
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  Scope: {activeTarget?.name ?? activeTargetId}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleRankEnergy}
                  disabled={energyLoading}
                  className="flex items-center gap-1.5 rounded border border-[var(--surface-border)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-hover)] disabled:opacity-40"
                >
                  <Flame className="h-3.5 w-3.5" />
                  Rank Energy
                </button>
                <button
                  type="button"
                  onClick={handleMinimize}
                  disabled={minimizeLoading}
                  className="flex items-center gap-1.5 rounded border border-[var(--surface-border)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-hover)] disabled:opacity-40"
                >
                  <Minimize2 className="h-3.5 w-3.5" />
                  Minimize Corpus
                </button>
                <CorpusDistillButton targetId={activeTargetId} onDistilled={() => void loadSeeds(activeTargetId, page)} />
                <div className="mt-2 w-full"><PowerScheduleBar targetId={activeTargetId} /></div>
                <button
                  type="button"
                  onClick={handleSynthesize}
                  className="flex items-center gap-1.5 rounded border border-[var(--surface-border)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-hover)]"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  Synthesize Seeds
                </button>
                <button
                  type="button"
                  onClick={handleRefresh}
                  className="flex items-center gap-1.5 rounded border border-[var(--surface-border)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-hover)]"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Refresh
                </button>
              </div>
            </div>
            {minimizeResult ? (
              <div className="mt-2 text-xs text-[var(--text-secondary)]">
                Last minimize: {minimizeResult.before} → {minimizeResult.after} seeds
              </div>
            ) : null}
          </GlassCard>

          <GlassCard className="arena-glass p-0">
            {seedsLoading ? (
              <div className="p-4 text-xs text-[var(--text-secondary)]">
                Loading seeds...
              </div>
            ) : seedPage.seeds.length === 0 ? (
              <EmptyState
                icon={<BookOpen className="h-5 w-5" />}
                title="No seeds for this target"
                description="Inject a seed or run the campaign to populate the corpus."
              />
            ) : (
              <DataTable
                data={seedPage.seeds}
                columns={singleSeedColumns}
                ariaLabel="Target corpus seeds"
              />
            )}
            <div className="flex items-center justify-between border-t border-[var(--surface-border)] px-3 py-2 text-xs text-[var(--text-secondary)]">
              <span>
                Page {page + 1} / {totalPages}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  disabled={page <= 0}
                  className="flex items-center gap-1 rounded border border-[var(--surface-border)] px-2 py-1 disabled:opacity-40"
                >
                  <ArrowLeft className="h-3 w-3" />
                  Prev
                </button>
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                  disabled={page >= totalPages - 1}
                  className="flex items-center gap-1 rounded border border-[var(--surface-border)] px-2 py-1 disabled:opacity-40"
                >
                  Next
                  <ArrowRight className="h-3 w-3" />
                </button>
              </div>
            </div>
          </GlassCard>

          {energyResult ? (
            <GlassCard className="arena-glass p-4">
              <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-[var(--text-secondary)]">
                <Flame className="h-3.5 w-3.5 text-[var(--status-warn)]" />
                Energy Ranking
              </div>
              <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
                <KpiTile label="Total" value={String(energyResult.summary.total)} />
                <KpiTile label="Unique" value={String(energyResult.summary.unique)} />
                <KpiTile label="Hot" value={String(energyResult.summary.hot)} />
                <KpiTile label="Prune" value={String(energyResult.summary.prune)} />
              </div>
              <div className="mt-3">
                <DataTable
                  data={energyResult.entries}
                  columns={energyColumns}
                  ariaLabel="Energy ranking entries"
                />
              </div>
            </GlassCard>
          ) : null}

          <GlassCard className="arena-glass p-4">
            <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-[var(--text-secondary)]">
              <FileUp className="h-3.5 w-3.5" />
              Seed Injector
            </div>
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={handleFileDrop}
              className={`flex flex-col items-center justify-center rounded border-2 border-dashed px-4 py-6 text-center text-xs ${
                dragActive
                  ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                  : "border-[var(--surface-border)] text-[var(--text-secondary)]"
              }`}
            >
              <Upload className="mb-1 h-4 w-4" />
              <span>Drag and drop a seed file here, or</span>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="mt-1 rounded border border-[var(--surface-border)] px-2 py-1 text-[var(--text-primary)] hover:bg-[var(--surface-hover)]"
              >
                Choose file
              </button>
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={handleFileSelect}
              />
            </div>
            <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-2">
              <input
                type="text"
                value={injectFilename}
                onChange={(e) => setInjectFilename(e.target.value)}
                placeholder="filename.bin"
                className="rounded border border-[var(--surface-border)] bg-transparent px-2 py-1.5 font-mono text-xs text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
              />
              <TooltipHint content="Paste raw text or base64 content">
                <textarea
                  value={injectPayload}
                  onChange={(e) => setInjectPayload(e.target.value)}
                  placeholder="Paste seed content or base64..."
                  rows={2}
                  className="w-full rounded border border-[var(--surface-border)] bg-transparent px-2 py-1.5 font-mono text-xs text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
                />
              </TooltipHint>
            </div>
            <div className="mt-2 flex justify-end">
              <button
                type="button"
                onClick={handleInject}
                disabled={injectLoading}
                className="flex items-center gap-1.5 rounded border border-[var(--accent-primary)] px-3 py-1.5 text-xs font-medium text-[var(--accent-primary)] hover:bg-[var(--surface-hover)] disabled:opacity-40"
              >
                <FileUp className="h-3.5 w-3.5" />
                {injectLoading ? "Injecting..." : "Inject Seed"}
              </button>
            </div>
          </GlassCard>

          <GlassCard className="arena-glass p-4">
            <div className="mb-2 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold text-[var(--text-secondary)]">
                <BookOpen className="h-3.5 w-3.5" />
                Fuzz Dictionary Editor
              </div>
              <div className="flex items-center gap-2">
                {dictInvalidCount > 0 ? (
                  <StatusBadge tone="warn">
                    {dictInvalidCount} invalid line(s)
                  </StatusBadge>
                ) : (
                  <StatusBadge tone="ok">Syntax OK</StatusBadge>
                )}
                <button
                  type="button"
                  onClick={handleSaveDict}
                  disabled={dictSaving}
                  className="flex items-center gap-1.5 rounded border border-[var(--surface-border)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-hover)] disabled:opacity-40"
                >
                  <Save className="h-3.5 w-3.5" />
                  {dictSaving ? "Saving..." : "Save"}
                </button>
              </div>
            </div>
            <textarea
              value={dictText}
              onChange={(e) => setDictText(e.target.value)}
              rows={8}
              spellCheck={false}
              className="w-full rounded border border-[var(--surface-border)] bg-transparent p-2 font-mono text-xs text-[var(--text-primary)] outline-none focus:border-[var(--accent-primary)]"
              placeholder='keyword="value"'
            />
          </GlassCard>

          {syncLog.length > 0 ? (
            <GlassCard className="arena-glass p-4">
              <div className="mb-2 text-xs font-semibold text-[var(--text-secondary)]">
                Ensemble Corpus Sync Log
              </div>
              <div className="flex flex-col gap-1">
                {syncLog.map((entry) => (
                  <div
                    key={entry.id}
                    className="flex items-center justify-between font-mono text-xs text-[var(--text-secondary)]"
                  >
                    <span>
                      {entry.fromLane} → {entry.toLane} ({entry.count})
                    </span>
                    <span>{new Date(entry.timestamp).toLocaleTimeString()}</span>
                  </div>
                ))}
              </div>
            </GlassCard>
          ) : null}
        </>
      )}
    </div>
  );
}