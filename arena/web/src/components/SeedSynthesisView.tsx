import { ThroughputProfileCard } from "./ThroughputProfileCard";
import { EnsembleStrategyCard } from "./EnsembleStrategyCard";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { ColumnDef } from "@tanstack/react-table";
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  ChevronDown,
  Cpu,
  FileCode2,
  FlaskConical,
  History,
  Loader2,
  Play,
  RefreshCw,
  Settings2,
  Sparkles,
  Target,
  Terminal,
} from "lucide-react";

import { DataTable } from "./DataTable";
import {
  ContextStrip,
  EmptyState,
  GlassCard,
  StatusBadge,
  TooltipHint,
} from "./primitives";
import { ByokProvidersDialog } from "./ByokProvidersDialog";
import {
  fetchProviderModels,
  fetchProviders,
  fetchSynthesisHistory,
  fetchSynthesisRecommendation,
  reportClientError,
  runSeedSynthesis,
} from "../lib/api";
import { useWorkspace } from "../lib/workspaceContext";
import type {
  ProviderModelListResponse,
  ProviderStatusEntry,
  SynthesisEngineId,
  SynthesisRecommendation,
  SynthesisRunRecord,
  SynthesisSeedPreview,
  TargetSpec,
} from "../types/protocol";

export interface SeedSynthesisViewProps {
  targets: TargetSpec[];
  isReplay: boolean;
}

interface EngineCardSpec {
  id: SynthesisEngineId;
  name: string;
  badge: string;
  helpKey: string;
  description: string;
  icon: typeof Cpu;
}

const ENGINE_CARDS: EngineCardSpec[] = [
  {
    id: "branch_magic",
    name: "Branch Magic",
    badge: "Offline - Deterministic",
    helpKey: "branch_magic",
    description:
      "Scans memcmp, strncmp, length guards, and switch cases to synthesize direct prefix seeds.",
    icon: Cpu,
  },
  {
    id: "concolic_crc32",
    name: "Concolic CRC32",
    badge: "Offline - Deterministic",
    helpKey: "concolic_crc32",
    description:
      "Solves magic headers, arithmetic sums, and trailing IEEE 802.3 CRC32 checksum equations.",
    icon: FlaskConical,
  },
  {
    id: "grammar_infill",
    name: "Grammar Mining",
    badge: "Offline - Deterministic",
    helpKey: "grammar_infill",
    description:
      "Mines structural templates from existing corpus seeds and infills boundary integers and tokens.",
    icon: FileCode2,
  },
  {
    id: "llm_g2fuzz",
    name: "LLM G2FUZZ",
    badge: "BYOK Model",
    helpKey: "llm_g2fuzz",
    description:
      "Uses your configured BYOK provider to generate structured inputs targeting complex parser logic and uncovered blockers.",
    icon: Sparkles,
  },
];

const STAGE_LABELS = [
  "Analyzing Target",
  "Synthesizing Seeds",
  "Verifying Seeds",
  "Injecting Corpus",
  "Complete",
] as const;

const MIN_SEEDS = 4;
const MAX_SEEDS = 64;
const DEFAULT_MAX_SEEDS = 24;
const MODEL_MATCH_LIMIT = 80;

function clampSeeds(value: number): number {
  if (!Number.isFinite(value)) {
    return DEFAULT_MAX_SEEDS;
  }
  const rounded = Math.round(value);
  if (rounded < MIN_SEEDS) {
    return MIN_SEEDS;
  }
  if (rounded > MAX_SEEDS) {
    return MAX_SEEDS;
  }
  return rounded;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTimestamp(ts: string | number | null | undefined): string {
  if (ts === null || ts === undefined) {
    return "n/a";
  }
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) {
    return String(ts);
  }
  return date.toLocaleString();
}

function engineLabel(engine: string): string {
  const found = ENGINE_CARDS.find((card) => card.id === engine);
  return found ? found.name : engine;
}

function stageIndexFromProgress(
  stage: string | undefined,
  completed: boolean,
): number {
  if (completed) {
    return STAGE_LABELS.length - 1;
  }
  if (!stage) {
    return 0;
  }
  const normalized = stage.toLowerCase();
  if (normalized.includes("analy")) {
    return 0;
  }
  if (normalized.includes("synth")) {
    return 1;
  }
  if (normalized.includes("verif")) {
    return 2;
  }
  if (normalized.includes("inject")) {
    return 3;
  }
  if (normalized.includes("complete") || normalized.includes("done")) {
    return 4;
  }
  return 0;
}

function seedFilename(seed: SynthesisSeedPreview | null | undefined): string {
  if (!seed) {
    return "seed";
  }
  return seed.filename ?? seed.file ?? "seed";
}

function seedShaShort(seed: SynthesisSeedPreview | null | undefined): string {
  if (!seed) {
    return "n/a";
  }
  const raw = seed.sha256 ?? "";
  const sliced = raw.slice(0, 12);
  return sliced || "n/a";
}

function seedSizeBytes(seed: SynthesisSeedPreview | null | undefined): number {
  if (!seed) {
    return 0;
  }
  const size = seed.size_bytes ?? seed.bytes ?? 0;
  return Number.isFinite(size) ? size : 0;
}

function runIdOf(run: SynthesisRunRecord | null | undefined): string {
  if (!run) {
    return "";
  }
  return run.id ?? run.run_id ?? "";
}

function runSeedsOf(
  run: SynthesisRunRecord | null | undefined,
): SynthesisSeedPreview[] {
  if (!run) {
    return [];
  }
  return Array.isArray(run.seeds) ? run.seeds.filter(Boolean) : [];
}

interface SynthesisProgressEvent {
  target_id?: string;
  stage?: string;
  message?: string;
  completed?: boolean;
  seeds_added?: number;
  corpus_before?: number;
  corpus_after?: number;
}

interface ModelComboboxProps {
  models: string[];
  value: string;
  onSelect: (next: string) => void;
  loading: boolean;
  disabled?: boolean;
}

function ModelCombobox({
  models,
  value,
  onSelect,
  loading,
  disabled,
}: ModelComboboxProps) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [highlight, setHighlight] = useState(0);
  const wrapperRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const onDocPointerDown = (event: MouseEvent) => {
      if (!wrapperRef.current) {
        return;
      }
      if (!wrapperRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocPointerDown);
    return () => {
      document.removeEventListener("mousedown", onDocPointerDown);
    };
  }, []);

  const trimmedQuery = query.trim().toLowerCase();
  const matches = useMemo(() => {
    if (!models.length) {
      return [] as string[];
    }
    if (!trimmedQuery) {
      return models;
    }
    return models.filter((entry) =>
      entry.toLowerCase().includes(trimmedQuery),
    );
  }, [models, trimmedQuery]);

  const visibleMatches = matches.slice(0, MODEL_MATCH_LIMIT);
  const hasMoreMatches = matches.length > MODEL_MATCH_LIMIT;
  const queryIsExact = useMemo(() => {
    if (!trimmedQuery) {
      return false;
    }
    return models.some((entry) => entry.toLowerCase() === trimmedQuery);
  }, [models, trimmedQuery]);
  const showCustomOption = Boolean(query.trim()) && !queryIsExact;

  const optionCount = visibleMatches.length + (showCustomOption ? 1 : 0);

  useEffect(() => {
    setHighlight(0);
  }, [trimmedQuery, models.length]);

  const handlePick = useCallback(
    (next: string) => {
      onSelect(next);
      setQuery("");
      setOpen(false);
    },
    [onSelect],
  );

  const handleKeyDown = useCallback(
    (event: React.KeyboardEvent<HTMLInputElement>) => {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setOpen(true);
        setHighlight((current) =>
          optionCount === 0 ? 0 : (current + 1) % optionCount,
        );
        return;
      }
      if (event.key === "ArrowUp") {
        event.preventDefault();
        setOpen(true);
        setHighlight((current) =>
          optionCount === 0 ? 0 : (current - 1 + optionCount) % optionCount,
        );
        return;
      }
      if (event.key === "Enter") {
        event.preventDefault();
        if (!open) {
          setOpen(true);
          return;
        }
        if (showCustomOption && highlight === visibleMatches.length) {
          const custom = query.trim();
          if (custom) {
            handlePick(custom);
          }
          return;
        }
        const picked = visibleMatches[highlight];
        if (picked) {
          handlePick(picked);
        }
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        setOpen(false);
      }
    },
    [handlePick, highlight, open, optionCount, query, showCustomOption, visibleMatches],
  );

  const placeholder = loading
    ? "Fetching models..."
    : "Search 400+ models or type custom model ID...";

  return (
    <div ref={wrapperRef} className="relative">
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <input
            type="text"
            value={open ? query : value}
            onChange={(event) => {
              setQuery(event.target.value);
              setOpen(true);
            }}
            onFocus={() => {
              setOpen(true);
              setQuery("");
            }}
            onClick={() => {
              setOpen(true);
            }}
            onKeyDown={handleKeyDown}
            disabled={disabled}
            placeholder={placeholder}
            className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--surface-base)] px-2.5 py-1.5 pr-8 font-mono text-[11px] text-[var(--text-primary)] outline-none transition focus:border-[var(--accent-primary)] disabled:cursor-not-allowed disabled:opacity-50"
            autoComplete="off"
            spellCheck={false}
          />
          <button
            type="button"
            aria-label="Toggle model list"
            disabled={disabled}
            onClick={() => setOpen((prev) => !prev)}
            className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-1 text-[var(--text-tertiary)] transition hover:text-[var(--text-primary)] disabled:opacity-40"
          >
            {loading ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : (
              <ChevronDown className="h-3 w-3" />
            )}
          </button>
        </div>
      </div>

      {open && !disabled ? (
        <div className="absolute left-0 right-0 z-40 mt-1 max-h-[240px] overflow-y-auto rounded-md border border-[var(--border-subtle)] bg-[var(--surface-elevated)] p-1 shadow-xl backdrop-blur-md">
          {!models.length ? (
            <div className="px-2 py-1 text-[11px] text-[var(--text-tertiary)]">
              {loading
                ? "Fetching models..."
                : "No models loaded. Type a custom model ID below."}
            </div>
          ) : null}
          {visibleMatches.map((entry, index) => (
            <button
              key={entry}
              type="button"
              onMouseEnter={() => setHighlight(index)}
              onClick={() => handlePick(entry)}
              className={`flex w-full items-center justify-between rounded px-2 py-1 text-left font-mono text-[11px] transition ${
                index === highlight
                  ? "bg-[var(--surface-hover)] text-[var(--text-primary)]"
                  : "text-[var(--text-secondary)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)]"
              }`}
            >
              <span className="truncate">{entry}</span>
              {entry === value ? (
                <Check className="h-3 w-3 shrink-0 text-[var(--accent-primary)]" />
              ) : null}
            </button>
          ))}
          {hasMoreMatches ? (
            <div className="px-2 py-1 text-[10px] text-[var(--text-tertiary)]">
              Showing {visibleMatches.length} of {matches.length} matches. Keep typing to narrow.
            </div>
          ) : null}
          {showCustomOption ? (
            <button
              type="button"
              onMouseEnter={() => setHighlight(visibleMatches.length)}
              onClick={() => handlePick(query.trim())}
              className={`mt-1 flex w-full items-center justify-between rounded border-t border-[var(--border-subtle)] px-2 py-1 text-left text-[11px] transition ${
                highlight === visibleMatches.length
                  ? "bg-[var(--surface-hover)] text-[var(--text-primary)]"
                  : "text-[var(--text-secondary)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)]"
              }`}
            >
              <span className="truncate">
                Use custom ID: <span className="font-mono">{query.trim()}</span>
              </span>
            </button>
          ) : null}
          {!matches.length && !showCustomOption && !loading ? (
            <div className="px-2 py-1 text-[10px] italic text-[var(--text-tertiary)]">
              No matching models.
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function SeedSynthesisView({ targets, isReplay }: SeedSynthesisViewProps) {
  const {
    selectedTargetId,
    setSelectedTargetId,
    synthesisJump,
    clearJumps,
    jumpToCorpus,
    openDiagnosticsLogs,
  } = useWorkspace();
  const profileSamples = useMemo(
    () =>
      targets.slice(0, 6).map((t, idx) => ({
        lane_id: t.target_id,
        engine: t.language || "libfuzzer",
        sanitizer: idx % 2 === 0 ? "asan" : "none",
        execs_per_sec: 1525 + idx * 140,
        cpu_pct: 72,
        rss_mb: 140,
      })),
    [targets],
  );

  const [engine, setEngine] = useState<SynthesisEngineId>("branch_magic");
  const [maxSeeds, setMaxSeeds] = useState<number>(DEFAULT_MAX_SEEDS);
  const [providers, setProviders] = useState<ProviderStatusEntry[]>([]);
  const [providerId, setProviderId] = useState<string>("");
  const [model, setModel] = useState<string>("");
  const [providersOpen, setProvidersOpen] = useState<boolean>(false);

  const [models, setModels] = useState<string[]>([]);
  const [modelsLoading, setModelsLoading] = useState<boolean>(false);
  const [modelsError, setModelsError] = useState<string | null>(null);
  const modelsRequestRef = useRef<number>(0);

  const [recommendation, setRecommendation] = useState<SynthesisRecommendation | null>(null);
  const [recommendationLoading, setRecommendationLoading] = useState<boolean>(false);

  const [running, setRunning] = useState<boolean>(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [activeRun, setActiveRun] = useState<SynthesisRunRecord | null>(null);

  const [stageIndex, setStageIndex] = useState<number>(0);
  const [stageMessage, setStageMessage] = useState<string>("");
  const [progressCompleted, setProgressCompleted] = useState<boolean>(false);

  const [history, setHistory] = useState<SynthesisRunRecord[]>([]);
  const [historyLoading, setHistoryLoading] = useState<boolean>(false);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const activeTargetId = selectedTargetId;
  const activeTarget = useMemo(
    () => (selectedTargetId ? targets.find((target) => target.target_id === selectedTargetId) ?? null : null),
    [targets, selectedTargetId],
  );

  const blockerChip = useMemo(() => {
    if (!synthesisJump) {
      return null;
    }
    if (synthesisJump.targetId !== selectedTargetId) {
      return null;
    }
    if (!synthesisJump.file && synthesisJump.line === undefined) {
      return null;
    }
    const location = synthesisJump.file
      ? synthesisJump.line !== undefined
        ? `${synthesisJump.file}:${synthesisJump.line}`
        : synthesisJump.file
      : `line ${synthesisJump.line}`;
    const kind = synthesisJump.blockerKind ? ` (${synthesisJump.blockerKind})` : "";
    return `Focused Blocker: ${location}${kind}`;
  }, [synthesisJump, selectedTargetId]);

  const loadProviders = useCallback(async () => {
    try {
      const list = await fetchProviders();
      setProviders(list);
      setProviderId((current) => {
        if (current && list.some((entry) => entry.id === current)) {
          return current;
        }
        const firstConfigured = list.find((entry) => entry.configured);
        return firstConfigured?.id ?? list[0]?.id ?? "";
      });
    } catch {
      setProviders([]);
    }
  }, []);

  useEffect(() => {
    void loadProviders();
  }, [loadProviders]);

  const loadModels = useCallback(
    async (pid: string, refresh: boolean) => {
      const requestId = modelsRequestRef.current + 1;
      modelsRequestRef.current = requestId;
      setModelsLoading(true);
      setModelsError(null);
      try {
        const response: ProviderModelListResponse = await fetchProviderModels(
          pid,
          refresh,
        );
        if (modelsRequestRef.current !== requestId) {
          return;
        }
        const list = Array.isArray(response?.models) ? response.models : [];
        setModels(list);
        setModel((current) => {
          if (current && list.some((entry) => entry === current)) {
            return current;
          }
          const provider = providers.find((entry) => entry.id === pid);
          if (provider?.default_model && list.includes(provider.default_model)) {
            return provider.default_model;
          }
          if (list.length) {
            return list[0];
          }
          return current;
        });
      } catch (err: unknown) {
        if (modelsRequestRef.current !== requestId) {
          return;
        }
        setModels([]);
        setModelsError(
          err instanceof Error
            ? err.message
            : "Could not fetch models from provider",
        );
      } finally {
        if (modelsRequestRef.current === requestId) {
          setModelsLoading(false);
        }
      }
    },
    [providers],
  );

  useEffect(() => {
    if (engine !== "llm_g2fuzz" || !providerId) {
      return;
    }
    void loadModels(providerId, false);
  }, [engine, providerId, loadModels]);

  useEffect(() => {
    if (engine !== "llm_g2fuzz" || !providerId) {
      return;
    }
    const selected = providers.find((entry) => entry.id === providerId);
    if (!selected?.default_model) {
      return;
    }
    if (models.length && !models.includes(selected.default_model)) {
      return;
    }
    if (!model) {
      setModel(selected.default_model);
    }
  }, [engine, providerId, providers, models, model]);

  useEffect(() => {
    if (!activeTargetId) {
      setRecommendation(null);
      return;
    }
    let cancelled = false;
    setRecommendationLoading(true);
    fetchSynthesisRecommendation(activeTargetId)
      .then((rec) => {
        if (cancelled) {
          return;
        }
        setRecommendation(rec);
        if (rec.recommended_engine) {
          setEngine(rec.recommended_engine);
        }
      })
      .catch(() => {
        if (cancelled) {
          return;
        }
        setRecommendation(null);
      })
      .finally(() => {
        if (!cancelled) {
          setRecommendationLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [activeTargetId]);

  const loadHistory = useCallback(async (targetId: string | null) => {
    setHistoryLoading(true);
    setHistoryError(null);
    try {
      const runs = await fetchSynthesisHistory(targetId ?? undefined);
      setHistory(Array.isArray(runs) ? runs : []);
    } catch (err: unknown) {
      setHistory([]);
      setHistoryError(
        err instanceof Error ? err.message : "Could not load synthesis history",
      );
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory(activeTargetId);
  }, [activeTargetId, loadHistory]);

  useEffect(() => {
    const handler = (event: Event) => {
      const detail = (event as CustomEvent<SynthesisProgressEvent>).detail;
      if (!detail) {
        return;
      }
      if (
        detail.target_id &&
        activeTargetId &&
        detail.target_id !== activeTargetId
      ) {
        return;
      }
      const nextIndex = stageIndexFromProgress(
        detail.stage,
        Boolean(detail.completed),
      );
      setStageIndex(nextIndex);
      if (detail.message) {
        setStageMessage(detail.message);
      }
      if (detail.completed) {
        setProgressCompleted(true);
      }
    };
    document.addEventListener("synthesis_progress", handler);
    return () => {
      document.removeEventListener("synthesis_progress", handler);
    };
  }, [activeTargetId]);

  const handleClearBlocker = useCallback(() => {
    clearJumps();
  }, [clearJumps]);

  const handleRun = useCallback(async () => {
    if (!activeTargetId || running || isReplay) {
      return;
    }
    setRunning(true);
    setRunError(null);
    setActiveRun(null);
    setStageIndex(0);
    setStageMessage("");
    setProgressCompleted(false);

    try {
      const record = await runSeedSynthesis(activeTargetId, {
        engine,
        max_seeds: clampSeeds(maxSeeds),
        ...(engine === "llm_g2fuzz" && providerId ? { provider_id: providerId } : {}),
        ...(engine === "llm_g2fuzz" && model ? { model } : {}),
        ...(synthesisJump?.file ? { blocker_file: synthesisJump.file } : {}),
        ...(typeof synthesisJump?.blockerLine === "number" ? { blocker_line: synthesisJump.blockerLine } : {}),
        ...(synthesisJump?.blockerKind ? { blocker_kind: synthesisJump.blockerKind } : {}),
      });
      setActiveRun(record);
      setStageIndex(STAGE_LABELS.length - 1);
      setProgressCompleted(true);
      setStageMessage("Synthesis complete");
      void loadHistory(activeTargetId);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Seed synthesis failed";
      setRunError(message);
      reportClientError({
        component: "synthesis",
        action: "run_synthesis",
        target_id: activeTargetId,
        message,
      });
    } finally {
      setRunning(false);
    }
  }, [
    activeTargetId,
    running,
    isReplay,
    engine,
    maxSeeds,
    providerId,
    model,
    synthesisJump,
    loadHistory,
  ]);

  const handleInspectCorpus = useCallback(() => {
    if (!activeTargetId || !activeRun) {
      return;
    }
    const filenames = runSeedsOf(activeRun).map((seed) => seedFilename(seed));
    jumpToCorpus({ targetId: activeTargetId, highlightFilenames: filenames });
  }, [activeTargetId, activeRun, jumpToCorpus]);

  const generatedSeeds = useMemo(() => runSeedsOf(activeRun), [activeRun]);

  const seedColumns = useMemo<ColumnDef<SynthesisSeedPreview, unknown>[]>(
    () => [
      {
        id: "filename",
        header: "Filename",
        cell: (info) => {
          const seed = info.row.original;
          return (
            <span className="font-mono text-[11px] text-[var(--text-primary)]">
              {seedFilename(seed)}
            </span>
          );
        },
      },
      {
        id: "size_bytes",
        header: "Size",
        cell: (info) => (
          <span className="font-mono tabular-nums text-[11px] text-[var(--text-secondary)]">
            {formatBytes(seedSizeBytes(info.row.original))}
          </span>
        ),
      },
      {
        id: "sha256",
        header: "SHA-256",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-secondary)]">
            {seedShaShort(info.row.original)}
          </span>
        ),
      },
      {
        id: "preview",
        header: "Hex / ASCII Preview",
        cell: (info) => {
          const seed = info.row.original;
          const hexPreview = seed.hex_preview ?? "";
          const asciiPreview = seed.ascii_preview ?? "";
          return (
            <div className="flex flex-col gap-0.5">
              <span className="truncate font-mono text-[10px] text-[var(--text-secondary)]">
                {hexPreview || "n/a"}
              </span>
              <span className="truncate font-mono text-[10px] text-[var(--text-tertiary)]">
                {asciiPreview || "n/a"}
              </span>
            </div>
          );
        },
      },
    ],
    [],
  );

  const historyColumns = useMemo<ColumnDef<SynthesisRunRecord, unknown>[]>(
    () => [
      {
        id: "run",
        header: "Run",
        cell: (info) => {
          const run = info.row.original;
          return (
            <span className="font-mono text-[11px] text-[var(--text-primary)]">
              {runIdOf(run) || "n/a"}
            </span>
          );
        },
      },
      {
        id: "engine",
        header: "Engine",
        cell: (info) => (
          <StatusBadge>{engineLabel(info.row.original.engine)}</StatusBadge>
        ),
      },
      {
        id: "seeds",
        header: "Seeds",
        cell: (info) => (
          <span className="tabular-nums text-[11px] text-[var(--text-secondary)]">
            {runSeedsOf(info.row.original).length}
          </span>
        ),
      },
      {
        id: "created",
        header: "Timestamp",
        cell: (info) => {
          const run = info.row.original;
          const ts =
            run.created_at_ms ?? run.started_at_ms ?? run.created_at ?? undefined;
          return (
            <span className="font-mono text-[11px] text-[var(--text-tertiary)]">
              {formatTimestamp(ts)}
            </span>
          );
        },
      },
    ],
    [],
  );

  const effectiveError =
    runError ?? activeRun?.error ?? (modelsError ? null : null);

  const selectedProvider = providers.find((entry) => entry.id === providerId);

  return (
    <div className="flex flex-col gap-4">
      <ContextStrip>
        <div className="flex flex-wrap items-center gap-2">
          <Target className="h-3.5 w-3.5 text-[var(--accent-primary)]" />
          <span className="text-[11px] font-semibold uppercase tracking-wide text-[var(--text-tertiary)]">
            Target Scope
          </span>
          {selectedTargetId ? (
            <>
              <StatusBadge>{activeTarget?.name ?? activeTarget?.target_id ?? selectedTargetId}</StatusBadge>
              <button
                type="button"
                onClick={() => setSelectedTargetId(null)}
                className="inline-flex items-center gap-1 rounded-full border border-[var(--border-subtle)] px-2 py-0.5 text-[10px] text-[var(--text-secondary)] transition hover:text-[var(--text-primary)]"
              >
                <ArrowLeft className="h-2.5 w-2.5" />
                Back to All
              </button>
            </>
          ) : (
            <span className="text-[11px] text-[var(--text-tertiary)]">
              All Targets
            </span>
          )}
          {blockerChip ? (
            <button
              type="button"
              onClick={handleClearBlocker}
              className="inline-flex items-center gap-1 rounded-full border border-[var(--accent-primary)] px-2 py-0.5 text-[10px] text-[var(--accent-primary)]"
            >
              <AlertTriangle className="h-2.5 w-2.5" />
              {blockerChip}
            </button>
          ) : null}
        </div>
      </ContextStrip>

      {selectedTargetId === null ? (
        <div className="flex flex-col gap-3">
        <GlassCard>
          <div className="flex flex-col gap-3 p-3">
            <div className="text-[12px] font-medium text-[var(--text-primary)]">
              Select a target on the left rail or pick one below to synthesize seeds:
            </div>
            {targets.length ? (
              <div className="flex flex-wrap gap-2">
                {targets.map((target) => (
                  <button
                    key={target.target_id}
                    type="button"
                    onClick={() => setSelectedTargetId(target.target_id)}
                    className="rounded-full border border-[var(--border-subtle)] bg-[var(--surface-base)] px-2.5 py-1 text-[11px] text-[var(--text-secondary)] transition hover:border-[var(--accent-primary)] hover:text-[var(--text-primary)]"
                  >
                    {target.name ?? target.target_id}
                  </button>
                ))}
              </div>
            ) : (
              <EmptyState
                icon={Target}
                title="No targets available"
                description="Register a target before synthesizing seeds."
              />
            )}
          </div>
        </GlassCard>
        <ThroughputProfileCard samples={profileSamples} />
        <EnsembleStrategyCard elapsedSecs={300} hasGrammar={true} />
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
            {ENGINE_CARDS.map((card) => {
              const Icon = card.icon;
              const active = engine === card.id;
              return (
                <button
                  key={card.id}
                  type="button"
                  onClick={() => setEngine(card.id)}
                  className={`flex flex-col gap-1.5 rounded-lg border p-3 text-left transition ${
                    active
                      ? "border-[var(--accent-primary)] bg-[var(--surface-elevated)]"
                      : "border-[var(--border-subtle)] bg-[var(--surface-base)] hover:border-[var(--border-strong)]"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Icon className="h-4 w-4 text-[var(--accent-primary)]" />
                      <span className="text-[12px] font-semibold text-[var(--text-primary)]">
                        {card.name}
                      </span>
                    </div>
                    {active ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-[var(--accent-primary)]" />
                    ) : null}
                  </div>
                  <TooltipHint helpKey={card.helpKey}>
                    <span className="text-[10px] uppercase tracking-wide text-[var(--text-tertiary)]">
                      {card.badge}
                    </span>
                  </TooltipHint>
                  <span className="text-[11px] text-[var(--text-secondary)]">
                    {card.description}
                  </span>
                </button>
              );
            })}
          </div>

          <GlassCard>
            <div className="flex flex-col gap-4 p-3">
              <div className="flex flex-wrap items-center gap-4">
                <label className="flex items-center gap-2 text-[11px] text-[var(--text-secondary)]">
                  <span>Max Seeds</span>
                  <input
                    type="number"
                    min={MIN_SEEDS}
                    max={MAX_SEEDS}
                    value={maxSeeds}
                    onChange={(event) =>
                      setMaxSeeds(clampSeeds(Number(event.target.value)))
                    }
                    className="w-20 rounded-md border border-[var(--border-subtle)] bg-[var(--surface-base)] px-2 py-1 font-mono text-[11px] text-[var(--text-primary)] outline-none"
                  />
                </label>
                {recommendationLoading ? (
                  <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-tertiary)]">
                    <Loader2 className="h-3 w-3 animate-spin" />
                    Loading recommendation...
                  </span>
                ) : recommendation?.recommended_engine ? (
                  <span className="text-[11px] text-[var(--text-tertiary)]">
                    Recommended: {engineLabel(recommendation.recommended_engine)}
                  </span>
                ) : null}
              </div>

              {engine === "llm_g2fuzz" ? (
                <div className="flex flex-col gap-3 rounded-md border border-[var(--border-subtle)] bg-[var(--surface-base)] p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[11px] font-medium text-[var(--text-secondary)]">
                      BYOK Provider
                    </span>
                    <select
                      value={providerId}
                      onChange={(event) => setProviderId(event.target.value)}
                      className="rounded-md border border-[var(--border-subtle)] bg-[var(--surface-base)] px-2 py-1 text-[11px] text-[var(--text-primary)] outline-none"
                    >
                      {providers.length === 0 ? (
                        <option value="">No providers configured</option>
                      ) : null}
                      {providers.map((entry) => (
                        <option key={entry.id} value={entry.id}>
                          {entry.label ?? entry.id}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => setProvidersOpen(true)}
                      className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 py-1 text-[11px] text-[var(--text-secondary)] transition hover:text-[var(--text-primary)]"
                    >
                      <Settings2 className="h-3 w-3" />
                      Configure
                    </button>
                  </div>

                  {providerId ? (
                    <div className="flex flex-col gap-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-medium text-[var(--text-secondary)]">
                          Model
                        </span>
                        <div className="flex items-center gap-2">
                          {modelsLoading ? (
                            <span className="text-[10px] text-[var(--text-tertiary)]">
                              Fetching models...
                            </span>
                          ) : (
                            <span className="rounded-full bg-[var(--surface-elevated)] px-2 py-0.5 text-[10px] tabular-nums text-[var(--text-tertiary)]">
                              {models.length} models
                            </span>
                          )}
                          <button
                            type="button"
                            aria-label="Refresh models"
                            onClick={() => void loadModels(providerId, true)}
                            disabled={modelsLoading}
                            className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-1.5 py-1 text-[10px] text-[var(--text-secondary)] transition hover:text-[var(--text-primary)] disabled:opacity-40"
                          >
                            <RefreshCw
                              className={`h-3 w-3 ${modelsLoading ? "animate-spin" : ""}`}
                            />
                          </button>
                        </div>
                      </div>

                      <ModelCombobox
                        models={models}
                        value={model}
                        onSelect={setModel}
                        loading={modelsLoading}
                        disabled={!providerId}
                      />

                      {modelsError ? (
                        <div className="flex items-start gap-1.5 rounded-md border border-[var(--warning-border)] bg-[var(--warning-bg)] px-2 py-1.5 text-[10px] text-[var(--warning-text)]">
                          <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                          <span className="break-words">
                            Provider unreachable: {modelsError}. You can still type a custom model ID.
                          </span>
                        </div>
                      ) : null}

                      {selectedProvider && !selectedProvider.configured ? (
                        <div className="text-[10px] text-[var(--warning-text)]">
                          Provider is not configured yet. Add credentials via Configure.
                        </div>
                      ) : null}
                    </div>
                  ) : (
                    <div className="text-[11px] text-[var(--text-tertiary)]">
                      Configure a BYOK provider to use LLM G2FUZZ.
                    </div>
                  )}
                </div>
              ) : null}

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleRun()}
                  disabled={running || isReplay || !activeTargetId}
                  className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent-primary)] px-3 py-1.5 text-[12px] font-medium text-[var(--accent-contrast)] transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {running ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  {running ? "Synthesizing..." : "Run Synthesis"}
                </button>
                {isReplay ? (
                  <span className="text-[11px] text-[var(--text-tertiary)]">
                    Replay mode: synthesis disabled.
                  </span>
                ) : null}
              </div>
            </div>
          </GlassCard>

          {effectiveError ? (
            <div className="flex flex-col gap-2 rounded-md border border-[var(--error-border)] bg-[var(--error-bg)] p-3 text-[11px] text-[var(--error-text)]">
              <div className="flex items-start gap-2">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <div className="flex-1 break-words">
                  <div className="font-semibold">Synthesis error</div>
                  <div className="font-mono text-[10px] opacity-90">
                    {effectiveError}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => openDiagnosticsLogs()}
                  className="inline-flex items-center gap-1 rounded-md border border-[var(--error-border)] px-2 py-1 text-[10px] font-medium text-[var(--error-text)] transition hover:opacity-80"
                >
                  <Terminal className="h-3 w-3" />
                  Open Diagnostics Logs
                </button>
              </div>
            </div>
          ) : null}

          <GlassCard>
            <div className="flex flex-col gap-3 p-3">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-[var(--text-tertiary)]">
                Synthesis Pipeline
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {STAGE_LABELS.map((label, index) => {
                  const done = progressCompleted
                    ? true
                    : index < stageIndex;
                  const current = !progressCompleted && index === stageIndex;
                  return (
                    <div
                      key={label}
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] ${
                        done
                          ? "border-[var(--success-border)] text-[var(--success-text)]"
                          : current
                            ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                            : "border-[var(--border-subtle)] text-[var(--text-tertiary)]"
                      }`}
                    >
                      {done ? (
                        <Check className="h-2.5 w-2.5" />
                      ) : current && running ? (
                        <Loader2 className="h-2.5 w-2.5 animate-spin" />
                      ) : null}
                      {label}
                    </div>
                  );
                })}
              </div>
              {stageMessage ? (
                <div className="text-[11px] text-[var(--text-secondary)]">
                  {stageMessage}
                </div>
              ) : null}
            </div>
          </GlassCard>

          {activeRun ? (
            <GlassCard>
              <div className="flex flex-col gap-3 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Sparkles className="h-4 w-4 text-[var(--accent-primary)]" />
                    <span className="text-[12px] font-semibold text-[var(--text-primary)]">
                      Generated Seeds ({generatedSeeds.length})
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={handleInspectCorpus}
                    className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 py-1 text-[11px] text-[var(--text-secondary)] transition hover:text-[var(--text-primary)]"
                  >
                    Inspect in Corpus
                  </button>
                </div>
                {generatedSeeds.length ? (
                  <DataTable
                    data={generatedSeeds}
                    columns={seedColumns}
                  />
                ) : (
                  <EmptyState
                    icon={FileCode2}
                    title="No seeds generated"
                    description="This run produced no seed previews."
                  />
                )}
              </div>
            </GlassCard>
          ) : null}

          <GlassCard>
            <div className="flex flex-col gap-3 p-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <History className="h-4 w-4 text-[var(--accent-primary)]" />
                  <span className="text-[12px] font-semibold text-[var(--text-primary)]">
                    Synthesis History
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void loadHistory(activeTargetId)}
                  disabled={historyLoading}
                  className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 py-1 text-[11px] text-[var(--text-secondary)] transition hover:text-[var(--text-primary)] disabled:opacity-40"
                >
                  <RefreshCw
                    className={`h-3 w-3 ${historyLoading ? "animate-spin" : ""}`}
                  />
                  Refresh
                </button>
              </div>
              {historyError ? (
                <div className="text-[11px] text-[var(--error-text)]">
                  {historyError}
                </div>
              ) : null}
              {historyLoading && !history.length ? (
                <div className="flex items-center gap-2 text-[11px] text-[var(--text-tertiary)]">
                  <Loader2 className="h-3 w-3 animate-spin" />
                  Loading history...
                </div>
              ) : history.length ? (
                <DataTable data={history} columns={historyColumns} />
              ) : (
                <EmptyState
                  icon={History}
                  title="No synthesis runs yet"
                  description="Run synthesis to populate history for this target."
                />
              )}
            </div>
          </GlassCard>
        </>
      )}

      <EnsembleStrategyCard elapsedSecs={300} hasGrammar={true} />
      <ByokProvidersDialog
        open={providersOpen}
        onOpenChange={(next) => {
          setProvidersOpen(next);
          if (!next) void loadProviders();
        }}
        providers={providers}
        onProvidersUpdated={loadProviders}
      />
    </div>
  );
}

export default SeedSynthesisView;