import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FileCode2,
  FlaskConical,
  Loader2,
  Play,
  RefreshCw,
  Settings2,
  Sparkles,
  Target,
  X,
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
  fetchProviders,
  fetchSynthesisHistory,
  fetchSynthesisRecommendation,
  runSeedSynthesis,
} from "../lib/api";
import { useWorkspace } from "../lib/workspaceContext";
import type {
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
    badge: "Offline · Deterministic",
    helpKey: "branch_magic",
    description:
      "Scans memcmp, strncmp, length guards, and switch cases to synthesize direct prefix seeds.",
    icon: Cpu,
  },
  {
    id: "concolic_crc32",
    name: "Concolic CRC32",
    badge: "Offline · Deterministic",
    helpKey: "concolic_crc32",
    description:
      "Solves magic headers, arithmetic sums, and trailing IEEE 802.3 CRC32 checksum equations.",
    icon: FlaskConical,
  },
  {
    id: "grammar_infill",
    name: "Grammar Mining",
    badge: "Offline · Deterministic",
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
    return "";
  }
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) {
    return String(ts);
  }
  return date.toLocaleString();
}

function engineLabel(engine: SynthesisEngineId): string {
  const found = ENGINE_CARDS.find((card) => card.id === engine);
  return found ? found.name : engine;
}

function stageIndexFromProgress(stage: string | undefined, completed: boolean): number {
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

interface SynthesisProgressEvent {
  target_id?: string;
  stage?: string;
  message?: string;
  completed?: boolean;
  seeds_added?: number;
  corpus_before?: number;
  corpus_after?: number;
}

export function SeedSynthesisView({ targets, isReplay }: SeedSynthesisViewProps) {
  const {
    selectedTargetId,
    setSelectedTargetId,
    synthesisJump,
    clearJumps,
    jumpToCorpus,
  } = useWorkspace();

  const [engine, setEngine] = useState<SynthesisEngineId>("branch_magic");
  const [maxSeeds, setMaxSeeds] = useState<number>(DEFAULT_MAX_SEEDS);
  const [providers, setProviders] = useState<ProviderStatusEntry[]>([]);
  const [providerId, setProviderId] = useState<string>("");
  const [model, setModel] = useState<string>("");
  const [providersOpen, setProvidersOpen] = useState<boolean>(false);

  const [recommendation, setRecommendation] = useState<SynthesisRecommendation | null>(null);
  const [recommendationLoading, setRecommendationLoading] = useState<boolean>(false);
  const [recommendationError, setRecommendationError] = useState<string | null>(null);

  const [running, setRunning] = useState<boolean>(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [activeRun, setActiveRun] = useState<SynthesisRunRecord | null>(null);

  const [stageIndex, setStageIndex] = useState<number>(0);
  const [stageMessage, setStageMessage] = useState<string>("");
  const [progressCompleted, setProgressCompleted] = useState<boolean>(false);

  const [history, setHistory] = useState<SynthesisRunRecord[]>([]);
  const [historyLoading, setHistoryLoading] = useState<boolean>(false);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const activeTargetId = selectedTargetId ?? targets[0]?.target_id ?? null;

  const activeTarget = useMemo(
    () => targets.find((target) => target.target_id === activeTargetId) ?? null,
    [targets, activeTargetId],
  );

  const blockerChip = useMemo(() => {
    if (!synthesisJump) {
      return null;
    }
    if (synthesisJump.targetId !== activeTargetId) {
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
  }, [synthesisJump, activeTargetId]);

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

  useEffect(() => {
    if (!providerId) {
      return;
    }
    const selected = providers.find((entry) => entry.id === providerId);
    if (selected?.default_model && !model) {
      setModel(selected.default_model);
    }
  }, [providerId, providers, model]);

  useEffect(() => {
    if (!activeTargetId) {
      setRecommendation(null);
      return;
    }
    let cancelled = false;
    setRecommendationLoading(true);
    setRecommendationError(null);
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
      .catch((err: unknown) => {
        if (cancelled) {
          return;
        }
        setRecommendation(null);
        setRecommendationError(
          err instanceof Error ? err.message : "Could not load recommendation",
        );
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
      setHistory(runs);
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

  const progressListenerRef = useRef<((event: Event) => void) | null>(null);

  useEffect(() => {
    const handler = (event: Event) => {
      const detail = (event as CustomEvent<SynthesisProgressEvent>).detail;
      if (!detail) {
        return;
      }
      if (detail.target_id && activeTargetId && detail.target_id !== activeTargetId) {
        return;
      }
      const nextIndex = stageIndexFromProgress(detail.stage, Boolean(detail.completed));
      setStageIndex(nextIndex);
      if (detail.message) {
        setStageMessage(detail.message);
      }
      if (detail.completed) {
        setProgressCompleted(true);
      }
    };
    progressListenerRef.current = handler;
    window.addEventListener("synthesis_progress", handler);
    return () => {
      window.removeEventListener("synthesis_progress", handler);
      progressListenerRef.current = null;
    };
  }, [activeTargetId]);

  const handleSelectTarget = useCallback(
    (nextId: string) => {
      setSelectedTargetId(nextId);
      if (synthesisJump && synthesisJump.targetId !== nextId) {
        clearJumps();
      }
    },
    [setSelectedTargetId, synthesisJump, clearJumps],
  );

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
        ...(synthesisJump?.line !== undefined ? { blocker_line: synthesisJump.line } : {}),
        ...(synthesisJump?.blockerKind ? { blocker_kind: synthesisJump.blockerKind } : {}),
      });
      setActiveRun(record);
      setStageIndex(STAGE_LABELS.length - 1);
      setProgressCompleted(true);
      setStageMessage("Synthesis complete");
      void loadHistory(activeTargetId);
    } catch (err: unknown) {
      setRunError(err instanceof Error ? err.message : "Seed synthesis failed");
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
    const filenames = (activeRun.seeds ?? []).map((seed) => seed.filename);
    jumpToCorpus({ targetId: activeTargetId, highlightFilenames: filenames });
  }, [activeTargetId, activeRun, jumpToCorpus]);

  const seedColumns = useMemo<ColumnDef<SynthesisSeedPreview, unknown>[]>(
    () => [
      {
        accessorKey: "filename",
        header: "Filename",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-primary)]">
            {info.getValue() as string}
          </span>
        ),
      },
      {
        accessorKey: "size_bytes",
        header: "Size",
        cell: (info) => (
          <span className="font-mono tabular-nums text-[11px] text-[var(--text-secondary)]">
            {formatBytes(info.getValue() as number)}
          </span>
        ),
      },
      {
        accessorKey: "sha256",
        header: "SHA-256",
        cell: (info) => {
          const value = info.getValue() as string;
          return (
            <span
              className="font-mono text-[11px] text-[var(--text-muted)]"
              title={value}
            >
              {value.slice(0, 12)}
            </span>
          );
        },
      },
      {
        accessorKey: "hex_preview",
        header: "Hex Preview",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-secondary)]">
            {(info.getValue() as string) || "n/a"}
          </span>
        ),
      },
      {
        accessorKey: "ascii_preview",
        header: "ASCII Preview",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[var(--text-secondary)]">
            {(info.getValue() as string) || "n/a"}
          </span>
        ),
      },
      {
        accessorKey: "rationale",
        header: "Rationale",
        cell: (info) => (
          <span className="text-[11px] text-[var(--text-secondary)]">
            {(info.getValue() as string) || "n/a"}
          </span>
        ),
      },
    ],
    [],
  );

  const seeds = activeRun?.seeds ?? [];
  const recommendedEngine = recommendation?.recommended_engine ?? null;
  const runDisabled = isReplay || running || !activeTargetId;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <ContextStrip tabId="synthesis" />

      <div className="min-h-0 flex-1 overflow-auto p-4">
        <div className="mx-auto flex max-w-6xl flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h1 className="text-[15px] font-semibold leading-6 text-[var(--text-primary)]">
                Seed Synthesis
              </h1>
              <p className="text-[12px] leading-5 text-[var(--text-secondary)]">
                Deterministic solvers and BYOK LLM synthesis craft structured inputs to get past
                magic headers, checksums, and parser plateaus without stopping active fuzzers.
              </p>
            </div>
            {isReplay ? (
              <StatusBadge tone="warn">Replay mode</StatusBadge>
            ) : null}
          </div>

          <GlassCard
            title="Step 1: Target and Optional Blocker Context"
            subtitle="Pick the target to synthesize seeds for. Jumping from Coverage pre-fills the blocker."
            helpKey="branch_magic"
          >
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-end gap-3">
                <label className="flex min-w-56 flex-1 flex-col gap-1">
                  <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                    Target
                  </span>
                  <select
                    value={activeTargetId ?? ""}
                    onChange={(event) => handleSelectTarget(event.target.value)}
                    className="h-8 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 text-[12px] text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    {targets.length === 0 ? (
                      <option value="">No targets available</option>
                    ) : null}
                    {targets.map((target) => (
                      <option key={target.target_id} value={target.target_id}>
                        {target.name ?? target.target_id}
                      </option>
                    ))}
                  </select>
                </label>
                {activeTarget ? (
                  <div className="flex items-center gap-2 text-[11px] text-[var(--text-muted)]">
                    <Target size={13} strokeWidth={1.7} aria-hidden="true" />
                    <span className="font-mono tabular-nums">{activeTarget.target_id}</span>
                  </div>
                ) : null}
              </div>

              {blockerChip ? (
                <div className="flex items-center justify-between gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-1.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <AlertTriangle
                      size={13}
                      strokeWidth={1.7}
                      aria-hidden="true"
                      className="shrink-0 text-[var(--status-warn)]"
                    />
                    <span className="truncate font-mono text-[11px] text-[var(--text-primary)]">
                      {blockerChip}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={handleClearBlocker}
                    className="inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-surface)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    <X size={12} strokeWidth={1.8} aria-hidden="true" />
                    Clear
                  </button>
                </div>
              ) : null}

              <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2">
                <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                  <span>Server Recommendation</span>
                  <TooltipHint
                    content="The server inspects the target and suggests the engine most likely to break the current plateau."
                    detail="Use the recommended engine unless you have a specific reason to pick another."
                  />
                </div>
                {recommendationLoading ? (
                  <div className="mt-1 flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)]">
                    <Loader2
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                      className="animate-spin"
                    />
                    Loading recommendation
                  </div>
                ) : recommendationError ? (
                  <p className="mt-1 text-[12px] text-[var(--status-err)]">
                    {recommendationError}
                  </p>
                ) : recommendation ? (
                  <div className="mt-1 flex flex-col gap-1">
                    <div className="flex items-center gap-2">
                      <StatusBadge tone="info">
                        {engineLabel(recommendation.recommended_engine)}
                      </StatusBadge>
                      {recommendation.reason ? (
                        <span className="text-[12px] text-[var(--text-secondary)]">
                          {recommendation.reason}
                        </span>
                      ) : null}
                    </div>
                  </div>
                ) : (
                  <p className="mt-1 text-[12px] text-[var(--text-muted)]">
                    No recommendation available for this target.
                  </p>
                )}
              </div>
            </div>
          </GlassCard>

          <GlassCard
            title="Step 2: Engine Selector"
            subtitle="Choose one of the four synthesis engines. The recommended engine is marked."
          >
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
              {ENGINE_CARDS.map((card) => {
                const Icon = card.icon;
                const selected = engine === card.id;
                const recommended = recommendedEngine === card.id;
                return (
                  <button
                    key={card.id}
                    type="button"
                    onClick={() => setEngine(card.id)}
                    aria-pressed={selected}
                    className={[
                      "flex h-full flex-col gap-2 rounded-lg border p-3 text-left transition-colors focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]",
                      selected
                        ? "border-[var(--accent-primary)] bg-[var(--accent-primary-subtle)]"
                        : "border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--text-muted)]",
                    ].join(" ")}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Icon
                          size={15}
                          strokeWidth={1.7}
                          aria-hidden="true"
                          className="shrink-0 text-[var(--text-secondary)]"
                        />
                        <span className="text-[13px] font-semibold leading-5 text-[var(--text-primary)]">
                          {card.name}
                        </span>
                      </div>
                      {recommended ? (
                        <StatusBadge tone="info">Recommended</StatusBadge>
                      ) : null}
                    </div>
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
                        {card.badge}
                      </span>
                      <TooltipHint helpKey={card.helpKey} />
                    </div>
                    <p className="text-[11px] leading-4 text-[var(--text-secondary)]">
                      {card.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </GlassCard>

          <GlassCard
            title="Step 3: Engine Parameters"
            subtitle="Tune seed count and, for LLM G2FUZZ, pick a BYOK provider and model."
            helpKey="byok_providers"
          >
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-end gap-3">
                <label className="flex w-40 flex-col gap-1">
                  <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                    Max Seeds
                  </span>
                  <input
                    type="number"
                    min={MIN_SEEDS}
                    max={MAX_SEEDS}
                    value={maxSeeds}
                    onChange={(event) => {
                      const parsed = Number(event.target.value);
                      setMaxSeeds(clampSeeds(parsed));
                    }}
                    className="h-8 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 font-mono tabular-nums text-[12px] text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  />
                  <span className="text-[10px] text-[var(--text-muted)]">
                    Range {MIN_SEEDS} to {MAX_SEEDS}
                  </span>
                </label>
              </div>

              {engine === "llm_g2fuzz" ? (
                <div className="flex flex-col gap-3 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3">
                  <div className="flex flex-wrap items-end gap-3">
                    <label className="flex min-w-48 flex-1 flex-col gap-1">
                      <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                        BYOK Provider
                      </span>
                      <select
                        value={providerId}
                        onChange={(event) => setProviderId(event.target.value)}
                        className="h-8 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 text-[12px] text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                      >
                        {providers.length === 0 ? (
                          <option value="">No providers configured</option>
                        ) : null}
                        {providers.map((provider) => (
                          <option key={provider.id} value={provider.id}>
                            {provider.label ?? provider.id}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="flex min-w-48 flex-1 flex-col gap-1">
                      <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                        Model ID
                      </span>
                      <input
                        type="text"
                        value={model}
                        onChange={(event) => setModel(event.target.value)}
                        placeholder="model-id"
                        className="h-8 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 font-mono text-[12px] text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                      />
                    </label>
                    <button
                      type="button"
                      onClick={() => setProvidersOpen(true)}
                      className="inline-flex h-8 items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 text-[12px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                    >
                      <Settings2 size={13} strokeWidth={1.7} aria-hidden="true" />
                      Manage BYOK Providers
                    </button>
                  </div>
                </div>
              ) : null}

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    void handleRun();
                  }}
                  disabled={runDisabled}
                  className="inline-flex h-8 items-center gap-1.5 rounded-md bg-[var(--accent-primary)] px-3 text-[12px] font-medium text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                >
                  {running ? (
                    <Loader2
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                      className="animate-spin"
                    />
                  ) : (
                    <Play size={13} strokeWidth={1.8} aria-hidden="true" />
                  )}
                  Run Seed Synthesis
                </button>
                {isReplay ? (
                  <span className="text-[11px] text-[var(--text-muted)]">
                    Synthesis is disabled in replay mode.
                  </span>
                ) : null}
                {runError ? (
                  <span className="text-[11px] text-[var(--status-err)]">{runError}</span>
                ) : null}
              </div>
            </div>
          </GlassCard>

          <GlassCard
            title="Step 4: Progress, Seeds, and History"
            subtitle="Live stage progress, generated seed preview, and recent synthesis jobs."
          >
            <div className="flex flex-col gap-4">
              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                    Synthesis Progress
                  </span>
                  {stageMessage ? (
                    <span className="truncate text-[11px] text-[var(--text-secondary)]">
                      {stageMessage}
                    </span>
                  ) : null}
                </div>
                <ol className="flex flex-wrap items-center gap-2">
                  {STAGE_LABELS.map((label, index) => {
                    const done = progressCompleted || index < stageIndex;
                    const active = !progressCompleted && index === stageIndex;
                    return (
                      <li
                        key={label}
                        className="flex items-center gap-1.5"
                        aria-current={active ? "step" : undefined}
                      >
                        <span
                          className={[
                            "inline-flex h-5 w-5 items-center justify-center rounded-full border text-[10px] font-mono tabular-nums",
                            done
                              ? "border-[var(--status-ok)] text-[var(--status-ok)]"
                              : active
                                ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                                : "border-[var(--border-subtle)] text-[var(--text-muted)]",
                          ].join(" ")}
                        >
                          {done ? (
                            <CheckCircle2 size={12} strokeWidth={1.8} aria-hidden="true" />
                          ) : (
                            index + 1
                          )}
                        </span>
                        <span
                          className={[
                            "text-[11px]",
                            done || active
                              ? "text-[var(--text-primary)]"
                              : "text-[var(--text-muted)]",
                          ].join(" ")}
                        >
                          {label}
                        </span>
                        {index < STAGE_LABELS.length - 1 ? (
                          <span
                            aria-hidden="true"
                            className="h-px w-4 bg-[var(--border-subtle)]"
                          />
                        ) : null}
                      </li>
                    );
                  })}
                </ol>
              </div>

              {activeRun ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2 text-[12px] text-[var(--text-primary)]">
                    <CheckCircle2
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                      className="text-[var(--status-ok)]"
                    />
                    <span className="font-mono tabular-nums">
                      Corpus: {activeRun.corpus_before} to {activeRun.corpus_after} (+
                      {activeRun.seeds_added} seeds)
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={handleInspectCorpus}
                    className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 text-[12px] text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    Inspect in Corpus
                  </button>
                </div>
              ) : null}

              <div className="flex flex-col gap-2">
                <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                  Generated Seeds
                </span>
                {seeds.length === 0 ? (
                  <EmptyState
                    icon={<FileCode2 size={18} strokeWidth={1.7} aria-hidden="true" />}
                    title="No seeds generated yet"
                    description="Run a synthesis job to preview generated seeds here."
                  />
                ) : (
                  <DataTable
                    data={seeds}
                    columns={seedColumns}
                    getRowId={(row) => row.filename}
                    maxHeight="320px"
                  />
                )}
              </div>

              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                    Recent Synthesis Jobs
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      void loadHistory(activeTargetId);
                    }}
                    className="inline-flex h-6 items-center gap-1 rounded-md px-1.5 text-[11px] text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
                  >
                    <RefreshCw size={12} strokeWidth={1.8} aria-hidden="true" />
                    Refresh
                  </button>
                </div>
                {historyLoading ? (
                  <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)]">
                    <Loader2
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                      className="animate-spin"
                    />
                    Loading history
                  </div>
                ) : historyError ? (
                  <p className="text-[12px] text-[var(--status-err)]">{historyError}</p>
                ) : history.length === 0 ? (
                  <p className="text-[12px] text-[var(--text-muted)]">
                    No synthesis jobs recorded for this target.
                  </p>
                ) : (
                  <ul className="flex flex-col gap-1.5">
                    {history.map((run) => (
                      <li
                        key={run.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge tone="info">
                            {engineLabel(run.engine as SynthesisEngineId)}
                          </StatusBadge>
                          <span className="font-mono tabular-nums text-[11px] text-[var(--text-secondary)]">
                            +{run.seeds_added} seeds
                          </span>
                          <span className="font-mono tabular-nums text-[11px] text-[var(--text-muted)]">
                            {run.corpus_before} to {run.corpus_after}
                          </span>
                        </div>
                        <span className="font-mono tabular-nums text-[11px] text-[var(--text-muted)]">
                          {formatTimestamp(run.created_at_ms)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </GlassCard>
        </div>
      </div>

      <ByokProvidersDialog
        open={providersOpen}
        onOpenChange={(open) => {
          setProvidersOpen(open);
          if (!open) {
            void loadProviders();
          }
        }}
        providers={providers}
        onProvidersUpdated={loadProviders}
      />
    </div>
  );
}

export default SeedSynthesisView;
