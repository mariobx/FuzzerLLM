import { useCallback, useEffect, useMemo, useState } from "react";
import type { ReactElement } from "react";

import { useWorkspace } from "./lib/workspaceContext";
import type { TabId } from "./lib/glossary";
import { arenaWs } from "./lib/wsClient";
import {
  UnauthorizedError,
  fetchCampaign,
  fetchCrashes,
  fetchFleet,
  fetchQueue,
  fetchTargetTelemetry,
  setAuthToken,
} from "./lib/api";
import type {
  AggregateTelemetry,
  CampaignSnapshot,
  CrashSummary,
  QueueSnapshot,
  TargetSpec,
  TelemetryPoint,
  WorkerTelemetry,
} from "./types/protocol";

import { LiquidGlassBackdrop } from "./components/LiquidGlassBackdrop";
import { LiquidGlassDefs } from "./components/LiquidGlassDefs";
import { TopHeader } from "./components/TopHeader";
import { WorkspaceRail } from "./components/WorkspaceRail";
import type { RailTargetSummary } from "./components/WorkspaceRail";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { LogsDrawer } from "./components/LogsDrawer";
import { GlossaryModal } from "./components/GlossaryModal";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import AuthModal from "./components/AuthModal";
import { OverviewView } from "./components/OverviewView";
import type {
  CrashSummary as OverviewCrashSummary,
  WorkerTelemetry as OverviewWorkerTelemetry,
} from "./components/OverviewView";
import { QueueView } from "./components/QueueView";
import { CoverageView } from "./components/CoverageView";
import { CrashesView } from "./components/CrashesView";
import { CorpusView } from "./components/CorpusView";
import { SeedSynthesisView } from "./components/SeedSynthesisView";
import { CompareView } from "./components/CompareView";
import { NodesView } from "./components/NodesView";
import type { CreateTabId } from "./components/TopHeader";
import SafetyLockBanner from "./components/SafetyLockBanner";
import { StudioView } from "./components/StudioView";
import { RankingView } from "./components/RankingView";
import WorkbenchView from "./components/WorkbenchView";
import { OssFuzzView } from "./components/OssFuzzView";
import {
  cancelStudioJob,
  fetchStudioState,
  handoffToArena,
  improveFromArena,
  launchStudioJob,
  listStudioRuns,
  loadStudioRun,
} from "./lib/studioApi";
import type {
  PipelineStageEvent,
  StudioJobSpec,
  StudioRunFolder,
  StudioStateSnapshot,
  StudioTargetArtifact,
} from "./types/studio";

const INITIAL_STUDIO_STATE: StudioStateSnapshot = {
  mode: "create",
  exec_enabled: false,
  active_job_id: undefined,
  job_status: "idle",
  stage: "",
  usage: {
    prompt_tokens: 0,
    completion_tokens: 0,
    total_tokens: 0,
    estimated_cost_usd: 0,
    model: "",
    provider_id: "",
  },
  candidates: [],
  targets: [],
  events: [],
  loaded_run_dir: undefined,
};

const TAB_ORDER: TabId[] = [
  "overview",
  "queue",
  "coverage",
  "crashes",
  "corpus",
  "synthesis",
  "compare",
  "nodes",
];

const RAIL_STORAGE_KEY = "arena_rail_collapsed";
const TIME_SERIES_LIMIT = 600;
const FLEET_REFRESH_MS = 10_000;
const DEFAULT_MAX_WORKERS = 8;
const DEFAULT_MEM_LIMIT_MB = 2048;

interface TargetAccumulator {
  execs: number;
  totalExecs: number;
  covEdges: number;
  corpusCount: number;
  stabilitySum: number;
  stabilityN: number;
  crashes: number;
  workers: number;
}

interface CorpusTargetSpec {
  id: string;
  name: string;
  lane?: string;
  language?: string;
}

function readText(source: object, key: string, fallback = ""): string {
  const value = (source as Record<string, unknown>)[key];
  return typeof value === "string" && value.length > 0 ? value : fallback;
}

function readNumber(source: object, key: string): number {
  const value = (source as Record<string, unknown>)[key];
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function readRailCollapsed(): boolean {
  try {
    return window.localStorage.getItem(RAIL_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!target || !(target instanceof HTMLElement)) {
    return false;
  }
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

function capSeries(points: TelemetryPoint[]): TelemetryPoint[] {
  return points.length > TIME_SERIES_LIMIT
    ? points.slice(points.length - TIME_SERIES_LIMIT)
    : points;
}

export default function App(): ReactElement {
  const workspace = useWorkspace();
  const {
    activeTab,
    setActiveTab,
    selectedTargetId,
    setSelectedTargetId,
    surface,
    setSurface,
    accent,
    setAccent,
    logsOpen,
    setLogsOpen,
    logsWorkerFilter,
    openDiagnosticsLogs,
  } = workspace;

  const [campaignMeta, setCampaignMeta] = useState<CampaignSnapshot | null>(null);
  const [queueSnapshot, setQueueSnapshot] = useState<QueueSnapshot | null>(null);
  const [isReplay, setIsReplay] = useState(false);
  const [maxWorkers, setMaxWorkers] = useState(DEFAULT_MAX_WORKERS);
  const [memLimitMb, setMemLimitMb] = useState(DEFAULT_MEM_LIMIT_MB);
  const [targets, setTargets] = useState<TargetSpec[]>([]);
  const [workers, setWorkers] = useState<WorkerTelemetry[]>([]);
  const [wsStatus, setWsStatus] = useState("disconnected");
  const [elapsedSecs, setElapsedSecs] = useState(0);
  const [durationLimitSecs, setDurationLimitSecs] = useState(0);
  const [authOpen, setAuthOpen] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [glossaryOpen, setGlossaryOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [railCollapsed, setRailCollapsed] = useState<boolean>(readRailCollapsed);
  const [selectedBatch, setSelectedBatch] = useState("all");
  const [hostCpuCores, setHostCpuCores] = useState(0);
  const [hostRamUsedMb, setHostRamUsedMb] = useState(0);
  const [hostRamTotalMb, setHostRamTotalMb] = useState(0);
  const [aggregate, setAggregate] = useState<AggregateTelemetry | null>(null);
  const [crashes, setCrashes] = useState<CrashSummary[]>([]);
  const [timeSeries, setTimeSeries] = useState<TelemetryPoint[]>([]);
  const [targetTimeSeries, setTargetTimeSeries] = useState<Record<string, TelemetryPoint[]>>({});
  const [studioMode, setStudioMode] = useState<"create" | "arena">("arena");
  const [createTab, setCreateTab] = useState<CreateTabId>("studio");
  const [execEnabled, setExecEnabled] = useState<boolean>(true);
  const [studioState, setStudioState] = useState<StudioStateSnapshot>(INITIAL_STUDIO_STATE);
  const [studioRuns, setStudioRuns] = useState<StudioRunFolder[]>([]);
  const [studioBusy, setStudioBusy] = useState<boolean>(false);
  const [workbenchGuidance, setWorkbenchGuidance] = useState<string>("");

  const refreshStudioState = async (): Promise<void> => {
    const snap = await fetchStudioState();
    setStudioState(snap);
    setExecEnabled(snap.exec_enabled);
  };

  const handleRefreshStudioRuns = async (): Promise<void> => {
    const res = await listStudioRuns();
    setStudioRuns(Array.isArray(res.runs) ? res.runs : []);
  };

  const handleLaunchStudioJob = async (
    spec: Partial<StudioJobSpec> & { kind: StudioJobSpec["kind"] }
  ): Promise<void> => {
    setStudioBusy(true);
    try {
      await launchStudioJob(spec);
      await refreshStudioState();
    } finally {
      setStudioBusy(false);
    }
  };

  const handleCancelStudioJob = async (jobId: string): Promise<void> => {
    await cancelStudioJob(jobId);
    await refreshStudioState();
  };

  const handleLoadStudioRun = async (path: string): Promise<void> => {
    const snap = await loadStudioRun(path);
    setStudioState(snap);
    setExecEnabled(snap.exec_enabled);
  };

  const handleSendToArena = async (
    targetOrId: string | StudioTargetArtifact,
    switchToArena = false
  ): Promise<void> => {
    const targetId = typeof targetOrId === "string" ? targetOrId : targetOrId.target_id;
    const target = studioState.targets.find((t) => t.target_id === targetId);
    if (!target) return;
    await handoffToArena({
      target_id: target.target_id,
      harness_path: target.harness_path ?? undefined,
      harness_code: target.harness_code,
      language: target.language,
      corpus_dir: target.corpus_dir ?? undefined,
      dict_entries: target.dict_entries,
      switch_to_arena: switchToArena,
    });
    await refreshStudioState();
    setSelectedTargetId(target.target_id);
    if (switchToArena) {
      setStudioMode("arena");
      setActiveTab("queue");
    }
  };

  const handleRunRepair = async (payload: {
    target_id: string;
    harness_code: string;
    compiler_error: string;
    guidance: string;
    provider_id?: string;
    model?: string;
    language: string;
  }): Promise<void> => {
    await launchStudioJob({
      kind: "repair",
      target_id: payload.target_id,
      harness_code: payload.harness_code,
      compiler_error: payload.compiler_error,
      guidance: payload.guidance,
      provider_id: payload.provider_id,
      model: payload.model,
    });
    await refreshStudioState();
  };

  const handleGenerateFromRanking = async (selectedSymbols: string[]): Promise<void> => {
    await launchStudioJob({ kind: "fuzz", selected_symbols: selectedSymbols });
    setCreateTab("studio");
    await refreshStudioState();
  };

  const handleImproveFromArena = async (targetId: string): Promise<void> => {
    const res = await improveFromArena({ target_id: targetId });
    setWorkbenchGuidance(res.guidance);
    setSelectedTargetId(targetId);
    setStudioMode("create");
    setCreateTab("workbench");
  };

  const studioRailTargets = useMemo<RailTargetSummary[]>(
    () =>
      studioState.targets.map(
        (t) =>
          ({
            target_id: t.target_id,
            name: t.symbol || t.target_id,
            language: t.language,
            stage: t.stage,
            status: "idle",
            execs_per_sec: 0,
            cov_edges: 0,
            crashes: 0,
            workers: 0,
          } as RailTargetSummary)
      ),
    [studioState.targets]
  );

  useEffect(() => {
    fetchStudioState()
      .then((snap) => {
        setStudioState(snap);
        setExecEnabled(snap.exec_enabled);
        if (snap.mode === "create") setStudioMode("create");
      })
      .catch(() => undefined);
    handleRefreshStudioRuns().catch(() => undefined);
  }, []);

  useEffect(() => {
    if (studioState.job_status !== "running") return;
    const id = window.setInterval(() => {
      refreshStudioState().catch(() => undefined);
    }, 2500);
    return () => window.clearInterval(id);
  }, [studioState.job_status]);

  useEffect(() => {
    const onStateUpdated = (ev: Event) => {
      const detail = (ev as CustomEvent<StudioStateSnapshot>).detail;
      if (detail) {
        setStudioState(detail);
        setExecEnabled(detail.exec_enabled);
      } else {
        refreshStudioState().catch(() => undefined);
      }
    };
    const onStageEvent = (ev: Event) => {
      const detail = (ev as CustomEvent<PipelineStageEvent>).detail;
      if (detail) {
        refreshStudioState().catch(() => undefined);
      }
    };
    document.addEventListener("studio_state_updated", onStateUpdated);
    document.addEventListener("studio_stage_event", onStageEvent);
    return () => {
      document.removeEventListener("studio_state_updated", onStateUpdated);
      document.removeEventListener("studio_stage_event", onStageEvent);
    };
  }, []);

  const headerRecord: object = campaignMeta?.campaign ?? {};
  const campaignName =
    readText(headerRecord, "name") ||
    readText(headerRecord, "campaign_name") ||
    readText(headerRecord, "target_id") ||
    "FuzzerLLM Arena";
  const campaignId = readText(headerRecord, "campaign_id") || null;
  const runnerState = campaignMeta?.campaign?.state ?? (isReplay ? "replaying" : "idle");
  const activeWorkers = workers.length;

  const effectiveHostCpuCores =
    hostCpuCores > 0
      ? hostCpuCores
      : Math.max(
          maxWorkers,
          activeWorkers,
          typeof navigator !== "undefined" && navigator.hardwareConcurrency
            ? navigator.hardwareConcurrency
            : 4,
        );
  const effectiveMaxWorkers = Math.max(maxWorkers, activeWorkers, 1);

  const queueBuildingCount = useMemo(() => {
    const items = queueSnapshot?.items ?? [];
    let count = 0;
    for (const item of items) {
      const status = readText(item, "status").toLowerCase();
      if (status === "building" || status === "queued" || status === "pending") {
        count += 1;
      }
    }
    return count;
  }, [queueSnapshot]);

  const railTargets = useMemo<RailTargetSummary[]>(() => {
    const accByTarget = new Map<string, TargetAccumulator>();
    for (const worker of workers) {
      const tid = readText(worker, "target_id");
      if (!tid) {
        continue;
      }
      const acc = accByTarget.get(tid) ?? {
        execs: 0,
        totalExecs: 0,
        covEdges: 0,
        corpusCount: 0,
        stabilitySum: 0,
        stabilityN: 0,
        crashes: 0,
        workers: 0,
      };
      acc.execs += readNumber(worker, "execs_per_sec");
      acc.totalExecs += readNumber(worker, "total_execs");
      acc.covEdges = Math.max(acc.covEdges, readNumber(worker, "cov_edges"));
      acc.corpusCount = Math.max(acc.corpusCount, readNumber(worker, "corpus_count"));
      acc.workers += 1;
      accByTarget.set(tid, acc);
    }

    for (const crash of crashes) {
      const tid = readText(crash, "target_id");
      if (!tid) {
        continue;
      }
      const acc = accByTarget.get(tid);
      if (acc) {
        acc.crashes += 1;
      }
    }

    const queueByTarget = new Map<string, object>();
    for (const item of queueSnapshot?.items ?? []) {
      const tid = readText(item, "target_id");
      if (tid && !queueByTarget.has(tid)) {
        queueByTarget.set(tid, item);
      }
    }

    const seen = new Set<string>();
    const result: RailTargetSummary[] = [];

    const pushTarget = (
      tid: string,
      spec: object | undefined,
      queueItem: object | undefined,
    ): void => {
      if (!tid || seen.has(tid)) {
        return;
      }
      seen.add(tid);
      const acc = accByTarget.get(tid);
      const source: object = spec ?? queueItem ?? {};
      const batchSource: object = queueItem ?? source;
      result.push({
        target_id: tid,
        name: readText(source, "name", tid),
        language: readText(source, "language", "unknown"),
        batch_label: readText(batchSource, "batch", "Unbatched"),
        status: acc ? "running" : readText(source, "status", "idle"),
        execs_per_sec: acc ? acc.execs : 0,
        cov_edges: acc ? acc.covEdges : 0,
        crashes: acc ? acc.crashes : 0,
        workers: acc ? acc.workers : 0,
      } as RailTargetSummary);
    };

    for (const spec of targets) {
      const tid = readText(spec, "target_id");
      pushTarget(tid, spec, queueByTarget.get(tid));
    }
    for (const [tid, item] of queueByTarget) {
      pushTarget(tid, undefined, item);
    }
    for (const tid of accByTarget.keys()) {
      pushTarget(tid, undefined, undefined);
    }

    return result;
  }, [targets, workers, queueSnapshot, crashes]);

  const batches = useMemo<string[]>(() => {
    const labels = new Set<string>();
    for (const target of railTargets) {
      labels.add(target.batch_label ?? "Unbatched");
    }
    return Array.from(labels).sort();
  }, [railTargets]);

  const filteredRailTargets = useMemo<RailTargetSummary[]>(() => {
    if (selectedBatch === "all") {
      return railTargets;
    }
    return railTargets.filter((t) => (t.batch_label ?? "Unbatched") === selectedBatch);
  }, [railTargets, selectedBatch]);

  const overviewAggregate = useMemo(
    () =>
      aggregate
        ? {
            ...aggregate,
            anomalies: aggregate.anomalies?.map((a) => ({
              ...a,
              worker_id: a.worker_id ?? "",
            })),
          }
        : null,
    [aggregate],
  );

  const overviewWorkers = useMemo<OverviewWorkerTelemetry[]>(
    () =>
      workers.map((w) => {
        const raw = w as unknown as Record<string, unknown>;
        const laneRaw = raw.lane_id ?? raw.lane;
        const lane = typeof laneRaw === "string" && laneRaw.length > 0 ? laneRaw : "default";
        const langRaw = raw.language;
        const language =
          typeof langRaw === "string" && langRaw.length > 0 ? langRaw : "unknown";
        return {
          ...w,
          lane,
          language,
        } as OverviewWorkerTelemetry;
      }),
    [workers],
  );

  const overviewCrashes = useMemo<OverviewCrashSummary[]>(
    () =>
      crashes.map((c) => {
        const raw = c as unknown as Record<string, unknown>;
        const idRaw = raw.id ?? raw.crash_id;
        const crash_id = typeof idRaw === "string" ? idRaw : "";
        const firstSeenRaw = raw.first_seen_ms;
        const first_seen_ms =
          typeof firstSeenRaw === "number" && Number.isFinite(firstSeenRaw) ? firstSeenRaw : 0;
        return {
          ...c,
          crash_id,
          first_seen_ms,
        } as OverviewCrashSummary;
      }),
    [crashes],
  );

  const selectedTargetSeries = useMemo<TelemetryPoint[]>(() => {
    if (!selectedTargetId) {
      return [];
    }
    const raw = targetTimeSeries[selectedTargetId] ?? [];
    return raw;
  }, [selectedTargetId, targetTimeSeries]);

  const corpusNodesTargets = useMemo<CorpusTargetSpec[]>(
    () =>
      targets.map((t) => {
        const raw = t as unknown as Record<string, unknown>;
        const idRaw = raw.target_id ?? raw.id;
        const id = typeof idRaw === "string" && idRaw.length > 0 ? idRaw : "unknown";
        const nameRaw = raw.name;
        const name =
          typeof nameRaw === "string" && nameRaw.length > 0 ? nameRaw : id;
        const laneRaw = raw.lane ?? raw.lane_id;
        const lane = typeof laneRaw === "string" && laneRaw.length > 0 ? laneRaw : undefined;
        const langRaw = raw.language;
        const language =
          typeof langRaw === "string" && langRaw.length > 0 ? langRaw : undefined;
        return { id, name, lane, language };
      }),
    [targets],
  );

  const handleBatchChange = useCallback((nextBatch: string): void => {
    setSelectedBatch(nextBatch);
  }, []);

  const handleSelectTarget = useCallback(
    (targetId: string | null): void => {
      setSelectedTargetId(targetId);
      if (targetId) {
        void fetchTargetTelemetry(targetId)
          .then((res) => {
            const rawPts = Array.isArray(res?.points) ? res.points : [];
            if (rawPts.length > 0) {
              const mapped: TelemetryPoint[] = rawPts.map((pt) => ({
                ts_ms: pt.ts_ms,
                t: Math.floor(pt.ts_ms / 1000),
                execs_per_sec: pt.execs_per_sec,
                total_execs: pt.total_execs,
                cov_edges: pt.cov_edges,
                corpus_count: pt.corpus_count,
                stability_pct: pt.stability_pct,
                unique_crashes: 0,
              }));
              setTargetTimeSeries((prev) => ({
                ...prev,
                [targetId]: capSeries(mapped),
              }));
            }
          })
          .catch(() => undefined);
      }
    },
    [setSelectedTargetId],
  );

  const toggleRail = useCallback((): void => {
    setRailCollapsed((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(RAIL_STORAGE_KEY, next ? "1" : "0");
      } catch {
        // ignore storage failures
      }
      return next;
    });
  }, []);

  const refreshStatus = useCallback(async (): Promise<void> => {
    try {
      const queue = await fetchQueue();
      setQueueSnapshot(queue);
    } catch {
      // ignore
    }
    try {
      const list = await fetchCrashes();
      setCrashes(list);
    } catch {
      // ignore
    }
  }, []);

  const openDiagnostics = useCallback((): void => {
    openDiagnosticsLogs();
  }, [openDiagnosticsLogs]);

  const handleAuthSubmit = useCallback(async (token: string): Promise<void> => {
    setAuthToken(token);
    setAuthError(null);
    try {
      const snapshot = await fetchCampaign();
      setCampaignMeta(snapshot);
      setAuthOpen(false);
      arenaWs.disconnect();
      arenaWs.connect();
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        setAuthError("Invalid authentication token");
      } else {
        setAuthError(err instanceof Error ? err.message : "Authentication failed");
      }
    }
  }, []);

  useEffect(() => {
    let cancelled = false;

    fetchCampaign()
      .then((snapshot) => {
        if (!cancelled) {
          setCampaignMeta(snapshot);
          setAggregate(snapshot.aggregate ?? null);
          const snap = snapshot as unknown as Record<string, unknown>;
          if (typeof snap.max_workers === "number" && snap.max_workers > 0) {
            setMaxWorkers(snap.max_workers);
          }
          if (typeof snap.mem_limit_mb === "number" && snap.mem_limit_mb > 0) {
            setMemLimitMb(snap.mem_limit_mb);
          }
          if (typeof snap.duration_limit_secs === "number" && snap.duration_limit_secs >= 0) {
            setDurationLimitSecs(snap.duration_limit_secs);
          }
          if (typeof snap.elapsed_secs === "number" && snap.elapsed_secs >= 0) {
            setElapsedSecs(Math.floor(snap.elapsed_secs));
          }
          if (snap.mode === "replay") {
            setIsReplay(true);
          }
          const snapTargets = (snapshot as unknown as { targets?: TargetSpec[] }).targets;
          if (Array.isArray(snapTargets)) {
            setTargets(snapTargets);
          }
        }
      })
      .catch((err: unknown) => {
        if (!cancelled && err instanceof UnauthorizedError) {
          setAuthOpen(true);
        }
      });

    fetchQueue()
      .then((snapshot) => {
        if (!cancelled) {
          setQueueSnapshot(snapshot);
        }
      })
      .catch(() => undefined);

    fetchCrashes()
      .then((list) => {
        if (!cancelled) {
          setCrashes(list);
        }
      })
      .catch(() => undefined);

    fetchFleet()
      .then((fleet) => {
        if (cancelled) {
          return;
        }
        const rawFleet = fleet as unknown as Record<string, unknown>;
        const ws = Array.isArray(rawFleet.workers)
          ? (rawFleet.workers as WorkerTelemetry[])
          : [];
        setWorkers(ws);
        const host = (rawFleet.host as Record<string, unknown> | undefined) ?? undefined;
        if (host) {
          const cores = host.cpu_cores;
          if (typeof cores === "number" && Number.isFinite(cores)) {
            setHostCpuCores(cores);
          }
          const ramUsed = host.ram_used_mb;
          if (typeof ramUsed === "number" && Number.isFinite(ramUsed)) {
            setHostRamUsedMb(ramUsed);
          }
          const ramTotal = host.ram_total_mb;
          if (typeof ramTotal === "number" && Number.isFinite(ramTotal)) {
            setHostRamTotalMb(ramTotal);
          }
        }
      })
      .catch(() => undefined);

    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    arenaWs.onStatus((status: string) => {
      setWsStatus(status);
    });
    arenaWs.connect();
    return () => {
      arenaWs.disconnect();
    };
  }, []);

  useEffect(() => {
    const interval = window.setInterval(() => {
      void fetchFleet()
        .then((fleet) => {
          const rawFleet = fleet as unknown as Record<string, unknown>;
          const ws = Array.isArray(rawFleet.workers)
            ? (rawFleet.workers as WorkerTelemetry[])
            : [];
          setWorkers(ws);
        })
        .catch(() => undefined);
    }, FLEET_REFRESH_MS);
    return () => {
      window.clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    const offTelemetry = arenaWs.onTelemetry((msg) => {
      const payload = msg as unknown as Record<string, unknown>;
      const agg = (payload.aggregate ?? payload) as Record<string, unknown>;
      const tsMs = typeof agg.ts_ms === "number" ? agg.ts_ms : Date.now();
      if (payload.aggregate) {
        setAggregate(payload.aggregate as AggregateTelemetry);
      }
      const nextWorkers: WorkerTelemetry[] = Array.isArray(payload.workers)
        ? payload.workers
        : [];
      if (Array.isArray(payload.workers)) {
        setWorkers(nextWorkers);
      }
      setTimeSeries((prev) => [
        ...prev,
        {
          ts_ms: tsMs,
          t: Math.floor(tsMs / 1000),
          execs_per_sec: Number(agg.execs_per_sec ?? 0) ?? 0,
          total_execs: Number(agg.total_execs ?? 0) ?? 0,
          cov_edges: Number(agg.cov_edges ?? 0) ?? 0,
          corpus_count: Number(agg.corpus_count ?? 0) ?? 0,
          stability_pct: Number(agg.stability_pct ?? 0) ?? 0,
          unique_crashes: Number(agg.unique_crashes ?? 0) ?? 0,
        },
      ]);
      const targetAgg = new Map<
        string,
        {
          execs: number;
          totalExecs: number;
          covEdges: number;
          corpusCount: number;
          stabilitySum: number;
          count: number;
        }
      >();
      for (const w of nextWorkers) {
        const prevAgg = targetAgg.get(w.target_id);
        const stab = typeof w.stability_pct === "number" ? w.stability_pct : 100;
        if (prevAgg) {
          prevAgg.execs += w.execs_per_sec ?? 0;
          prevAgg.totalExecs += w.total_execs ?? 0;
          prevAgg.covEdges = Math.max(prevAgg.covEdges, w.cov_edges ?? 0);
          prevAgg.corpusCount = Math.max(prevAgg.corpusCount, w.corpus_count ?? 0);
          prevAgg.stabilitySum += stab;
          prevAgg.count += 1;
        } else {
          targetAgg.set(w.target_id, {
            execs: w.execs_per_sec ?? 0,
            totalExecs: w.total_execs ?? 0,
            covEdges: w.cov_edges ?? 0,
            corpusCount: w.corpus_count ?? 0,
            stabilitySum: stab,
            count: 1,
          });
        }
      }
      setTargetTimeSeries((prev) => {
        const next: Record<string, TelemetryPoint[]> = { ...prev };
        for (const [targetId, a] of targetAgg) {
          const existing = (prev[targetId] as TelemetryPoint[] | undefined) ?? [];
          next[targetId] = capSeries([
            ...existing,
            {
              ts_ms: tsMs,
              t: Math.floor(tsMs / 1000),
              execs_per_sec: a.execs,
              total_execs: a.totalExecs,
              cov_edges: a.covEdges,
              corpus_count: a.corpusCount,
              stability_pct: a.count > 0 ? a.stabilitySum / a.count : 100,
              unique_crashes: 0,
            },
          ]);
        }
        return next;
      });
    });
    return () => {
      offTelemetry();
    };
  }, []);

  useEffect(() => {
    const interval = window.setInterval(() => {
      setElapsedSecs((prev) => prev + 1);
    }, 1000);
    return () => {
      window.clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    const handleKey = (event: KeyboardEvent): void => {
      if (isEditableTarget(event.target)) {
        return;
      }
      if (event.key === "?") {
        setGlossaryOpen((prev) => !prev);
        return;
      }
      if ((event.key === "`" && (event.metaKey || event.ctrlKey)) || ((event.key === "l" || event.key === "L") && !event.ctrlKey && !event.metaKey && !event.altKey)) {
        setLogsOpen(!logsOpen);
        return;
      }
      const idx = Number(event.key);
      if (Number.isInteger(idx) && idx >= 1 && idx <= TAB_ORDER.length && !event.ctrlKey && !event.metaKey) {
        setActiveTab(TAB_ORDER[idx - 1]);
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => {
      window.removeEventListener("keydown", handleKey);
    };
  }, [logsOpen, setActiveTab, setLogsOpen]);

  const handleReplayLoaded = useCallback((id: string): void => {
    setCampaignId(id);
  }, []);

  const setCampaignId = useCallback((id: string): void => {
    setCampaignMeta((prev) => {
      if (!prev) {
        return prev;
      }
      return {
        ...prev,
        campaign: {
          ...prev.campaign,
          campaign_id: id,
        } as typeof prev.campaign,
      };
    });
    setIsReplay(true);
  }, []);

    const toOverviewPoints = (pts: TelemetryPoint[]) =>
    pts.map((p) => ({
      t: p.t ?? Math.floor(p.ts_ms / 1000),
      execs_per_sec: p.execs_per_sec,
      total_execs: p.total_execs ?? 0,
      cov_edges: p.cov_edges,
      corpus_count: p.corpus_count,
      stability_pct: p.stability_pct,
    }));

const renderTab = (): ReactElement => {
    switch (activeTab) {
      case "overview":
        return (
          <OverviewView
            aggregate={overviewAggregate}
            workers={overviewWorkers}
            crashes={overviewCrashes}
            timeSeries={toOverviewPoints(timeSeries)}
            selectedTargetId={selectedTargetId}
            targetTimeSeries={toOverviewPoints(selectedTargetSeries)}
          />
        );
      case "queue":
        return (
          <QueueView
            isReplay={isReplay}
            onQueueChanged={() => {
              void refreshStatus();
            }}
          />
        );
      case "coverage":
        return <CoverageView targets={targets} isReplay={isReplay} onImproveHarness={(tid: string) => { void handleImproveFromArena(tid); }} />;
      case "crashes":
        return <CrashesView isReplay={isReplay} />;
      case "corpus":
        return <CorpusView targets={corpusNodesTargets} isReplay={isReplay} />;
      case "synthesis":
        return <SeedSynthesisView targets={targets} isReplay={isReplay} />;
      case "compare":
        return (
          <CompareView
            currentCampaignId={campaignId}
            selectedTargetId={selectedTargetId}
            targets={targets}
            workers={workers}
            crashes={crashes}
          />
        );
      case "nodes":
        return <NodesView targets={corpusNodesTargets as unknown as Array<{ id: string; name: string; [key: string]: unknown }>} isReplay={isReplay} />;
      default:
        return (
          <OverviewView
            aggregate={overviewAggregate}
            workers={overviewWorkers}
            crashes={overviewCrashes}
            timeSeries={toOverviewPoints(timeSeries)}
            selectedTargetId={selectedTargetId}
            targetTimeSeries={toOverviewPoints(selectedTargetSeries)}
          />
        );
    }
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent): void => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const el = document.activeElement as HTMLElement | null;
        const tag = el?.tagName ?? "";
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el?.isContentEditable) {
          return;
        }
        e.preventDefault();
        setPaletteOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const arenaTabs: Array<[TabId, string]> = [
      ["overview", "Overview"],
      ["queue", "Queue"],
      ["coverage", "Coverage"],
      ["crashes", "Crashes"],
      ["corpus", "Corpus"],
      ["synthesis", "Seed Synthesis"],
      ["compare", "Compare"],
      ["nodes", "Nodes"],
    ];
    const studioTabs: Array<[CreateTabId, string]> = [
      ["studio", "Studio Overview"],
      ["ranking", "Target Ranking"],
      ["workbench", "Harness Workbench"],
      ["ossfuzz", "OSS-Fuzz Export"],
    ];
    const items: PaletteAction[] = [
      ...arenaTabs.map(([tab, label]) => ({
        id: `arena-${tab}`,
        label: `Go to ${label}`,
        section: "Arena",
        onRun: () => {
          setStudioMode("arena");
          setActiveTab(tab);
        },
      })),
      ...studioTabs.map(([tab, label]) => ({
        id: `create-${tab}`,
        label: `Open ${label}`,
        section: "Create Studio",
        onRun: () => {
          setStudioMode("create");
          setCreateTab(tab);
        },
      })),
      {
        id: "util-logs",
        label: "Toggle Worker Logs",
        section: "Tools",
        onRun: () => setLogsOpen(!logsOpen),
      },
      {
        id: "util-glossary",
        label: "Open Glossary and Help",
        section: "Tools",
        onRun: () => setGlossaryOpen(true),
      },
    ];
    for (const t of targets) {
      const tid = typeof t.id === "string" ? t.id : "";
      if (!tid) continue;
      const tname = typeof t.name === "string" && t.name ? t.name : tid;
      items.push({
        id: `target-${tid}`,
        label: tname,
        section: "Targets",
        hint: tid,
        onRun: () => {
          setStudioMode("arena");
          handleSelectTarget(tid);
        },
      });
    }
    return items;
  }, [targets, logsOpen, handleSelectTarget, setActiveTab, setLogsOpen]);

  return (
    <div className="arena-app" data-surface={surface} data-accent={accent}>
      <LiquidGlassDefs />
      <LiquidGlassBackdrop />
      <TopHeader
        studioMode={studioMode}
        onChangeStudioMode={setStudioMode}
        createTab={createTab}
        onSelectCreateTab={setCreateTab}
        execEnabled={execEnabled}
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        campaignName={campaignName}
        runnerState={runnerState}
        isReplay={isReplay}
        wsStatus={wsStatus}
        elapsedSecs={elapsedSecs}
        durationLimitSecs={durationLimitSecs}
        activeWorkers={activeWorkers}
        maxWorkers={effectiveMaxWorkers}
        hostCpuCores={effectiveHostCpuCores}
        crashCount={crashes.length}
        queueBuildingCount={queueBuildingCount}
        surface={surface}
        accent={accent}
        onChangeSurface={setSurface}
        onChangeAccent={setAccent}
        onOpenHelp={() => setGlossaryOpen(true)}
        onOpenPalette={() => setPaletteOpen(true)}
        onToggleLogs={() => setLogsOpen(!logsOpen)}
        logsOpen={logsOpen}
        onReplayLoaded={handleReplayLoaded}
      />
      <div className="arena-body">
        <WorkspaceRail
          studioMode={studioMode}
          collapsed={railCollapsed}
          onToggleCollapse={toggleRail}
          targets={studioMode === "create" ? studioRailTargets : filteredRailTargets}
          batches={batches}
          selectedBatch={selectedBatch}
          onSelectBatch={handleBatchChange}
          selectedTargetId={selectedTargetId}
          onSelectTarget={handleSelectTarget}
          onAddFolder={() => setActiveTab("queue")}
          activeWorkers={activeWorkers}
          hostCpuCores={effectiveHostCpuCores}
          hostRamUsedMb={hostRamUsedMb}
          hostRamTotalMb={hostRamTotalMb}
          isReplay={isReplay}
        />
        <main className="arena-main">
          <ErrorBoundary
            viewName={studioMode === "create" ? createTab : activeTab}
            resetKey={`${studioMode}:${studioMode === "create" ? createTab : activeTab}:${selectedTargetId ?? "all"}`}
            onOpenDiagnostics={openDiagnostics}
          >
            {studioMode === "create" ? (
              <>
                {createTab === "studio" ? (
                  <StudioView
                    studioState={studioState}
                    runs={studioRuns}
                    busy={studioBusy}
                    onLaunchJob={handleLaunchStudioJob}
                    onCancelJob={handleCancelStudioJob}
                    onLoadRun={handleLoadStudioRun}
                    onRefreshRuns={handleRefreshStudioRuns}
                    onSendToArena={(targetId) => handleSendToArena(targetId, true)}
                    onSelectTarget={(targetId) => {
                      setSelectedTargetId(targetId);
                      setCreateTab("workbench");
                    }}
                  />
                ) : null}
                {createTab === "ranking" ? (
                  <RankingView
                    candidates={studioState.candidates}
                    busy={studioBusy}
                    onGenerateHarnesses={(syms) => {
                      void handleGenerateFromRanking(syms);
                    }}
                    onRunRank={() => setCreateTab("studio")}
                  />
                ) : null}
                {createTab === "workbench" ? (
                  <WorkbenchView
                    targets={studioState.targets}
                    selectedTargetId={selectedTargetId}
                    initialGuidance={workbenchGuidance}
                    busy={studioBusy}
                    onSelectTarget={setSelectedTargetId}
                    onRunRepair={handleRunRepair}
                    onSendToArena={handleSendToArena}
                  />
                ) : null}
                {createTab === "ossfuzz" ? (
                  <OssFuzzView
                    targets={studioState.targets}
                    selectedTargetId={selectedTargetId}
                    onSelectTarget={setSelectedTargetId}
                  />
                ) : null}
              </>
            ) : (
              <>
                <SafetyLockBanner
                  execEnabled={execEnabled}
                  isReplay={isReplay}
                  onSwitchToCreate={() => setStudioMode("create")}
                />
                {renderTab()}
              </>
            )}
          </ErrorBoundary>
        </main>
      </div>
      <LogsDrawer
        open={logsOpen}
        onToggle={() => setLogsOpen(!logsOpen)}
        initialWorkerFilter={logsWorkerFilter}
      />
      <GlossaryModal open={glossaryOpen} onOpenChange={setGlossaryOpen} />
      <CommandPalette actions={paletteActions} open={paletteOpen} onClose={() => setPaletteOpen(false)} />
      <AuthModal
        open={authOpen}
        error={authError}
        onSubmit={(tok) => {
          void handleAuthSubmit(tok);
        }}
      />
    </div>
  );
}
