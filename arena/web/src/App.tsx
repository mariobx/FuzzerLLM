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
  setAuthToken,
} from "./lib/api";
import type {
  AggregateTelemetry,
  CampaignSnapshot,
  CrashSummary,
  FleetStatus,
  QueueSnapshot,
  TargetSpec,
  TelemetryPoint,
  WorkerTelemetry,
} from "./types/protocol";

import { TopHeader } from "./components/TopHeader";
import { WorkspaceRail } from "./components/WorkspaceRail";
import type { RailTargetSummary } from "./components/WorkspaceRail";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { LogsDrawer } from "./components/LogsDrawer";
import { GlossaryModal } from "./components/GlossaryModal";
import AuthModal from "./components/AuthModal";
import { OverviewView } from "./components/OverviewView";
import { QueueView } from "./components/QueueView";
import { CoverageView } from "./components/CoverageView";
import { CrashesView } from "./components/CrashesView";
import { CorpusView } from "./components/CorpusView";
import { SeedSynthesisView } from "./components/SeedSynthesisView";
import { CompareView } from "./components/CompareView";
import { NodesView } from "./components/NodesView";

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
const DEFAULT_MAX_WORKERS = 8;
const DEFAULT_MEM_LIMIT_MB = 2048;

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
  const [railCollapsed, setRailCollapsed] = useState<boolean>(readRailCollapsed);
  const [selectedBatch, setSelectedBatch] = useState("all");
  const [hostCpuCores, setHostCpuCores] = useState(0);
  const [hostRamUsedMb, setHostRamUsedMb] = useState(0);
  const [hostRamTotalMb, setHostRamTotalMb] = useState(0);
  const [aggregate, setAggregate] = useState<AggregateTelemetry | null>(null);
  const [crashes, setCrashes] = useState<CrashSummary[]>([]);
  const [timeSeries, setTimeSeries] = useState<TelemetryPoint[]>([]);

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
  const effectiveMaxWorkers = maxWorkers > 0 ? maxWorkers : Math.max(activeWorkers, 1);

  const railTargets = useMemo<RailTargetSummary[]>(() => {
    const workerByTarget = new Map<string, WorkerTelemetry>();
    for (const worker of workers) {
      const tid = readText(worker, "target_id");
      if (tid) {
        workerByTarget.set(tid, worker);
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

    const pushTarget = (tid: string, spec: object | undefined, queueItem: object | undefined): void => {
      if (!tid || seen.has(tid)) {
        return;
      }
      seen.add(tid);
      const worker = workerByTarget.get(tid);
      const source: object = spec ?? queueItem ?? {};
      const batchSource: object = queueItem ?? source;
      result.push({
        target_id: tid,
        name: readText(source, "name", tid),
        language: readText(source, "language", "unknown"),
        batch_label: readText(batchSource, "batch", "Unbatched"),
        status: worker ? readText(worker, "state", "running") : readText(source, "status", "idle"),
        execs_per_sec: worker ? readNumber(worker, "execs_per_sec") : 0,
        cov_edges: worker ? readNumber(worker, "cov_edges") : 0,
        crashes: worker ? readNumber(worker, "crashes") : 0,
        workers: worker ? 1 : 0,
      } as RailTargetSummary);
    };

    for (const spec of targets) {
      const tid = readText(spec, "target_id");
      pushTarget(tid, spec, queueByTarget.get(tid));
    }
    for (const [tid, item] of queueByTarget) {
      pushTarget(tid, undefined, item);
    }
    for (const [tid, worker] of workerByTarget) {
      pushTarget(tid, undefined, undefined);
      void worker;
    }

    return result;
  }, [targets, workers, queueSnapshot]);

  const batches = useMemo<string[]>(() => {
    const labels = new Set<string>();
    for (const target of railTargets) {
      labels.add(target.batch_label ?? "Unbatched");
    }
    return Array.from(labels).sort();
  }, [railTargets]);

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

  const overviewWorkers = useMemo(
    () => workers.map((w) => ({ ...w, lane: w.lane_id })),
    [workers],
  );

  const overviewCrashes = useMemo(
    () => crashes.map((c) => ({ ...c, crash_id: c.id })),
    [crashes],
  );

  const overviewTimeSeries = useMemo(
    () =>
      timeSeries.map((p) => ({
        ...p,
        t: p.ts_ms / 1000,
        total_execs: aggregate?.total_execs ?? 0,
      })),
    [timeSeries, aggregate],
  );

  const corpusNodesTargets = useMemo(
    () => targets.map((t) => ({ ...t, id: t.target_id, name: t.target_id })),
    [targets],
  );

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

    fetchFleet()
      .then((fleet: FleetStatus) => {
        if (cancelled) {
          return;
        }
        const hostInfo: object = (fleet as unknown as { host?: object }).host ?? fleet;
        setHostCpuCores(readNumber(hostInfo, "cpu_cores"));
        setHostRamUsedMb(readNumber(hostInfo, "ram_used_mb"));
        setHostRamTotalMb(readNumber(hostInfo, "ram_total_mb"));
      })
      .catch(() => undefined);

    fetchCrashes()
      .then((list) => {
        if (!cancelled) {
          setCrashes(list);
        }
      })
      .catch(() => undefined);

    arenaWs.connect();
    const offStatus = arenaWs.onStatus((status) => setWsStatus(status));
    const offTelemetry = arenaWs.onTelemetry((payload) => {
      setWorkers(payload.workers);
      if (payload.aggregate) {
        setAggregate(payload.aggregate);
        setElapsedSecs(payload.aggregate.elapsed_secs ?? 0);
        setDurationLimitSecs(payload.aggregate.duration_limit_secs ?? 0);
        const point = { ...payload.aggregate, ts: Date.now() } as unknown as TelemetryPoint;
        setTimeSeries((prev) => {
          const next = [...prev, point];
          return next.length > TIME_SERIES_LIMIT
            ? next.slice(next.length - TIME_SERIES_LIMIT)
            : next;
        });
      }
    });

    const handleQueueUpdated = (): void => {
      fetchQueue()
        .then((snapshot) => setQueueSnapshot(snapshot))
        .catch(() => undefined);
    };

    const handleCrashDiscovered = (): void => {
      fetchCrashes()
        .then((list) => setCrashes(list))
        .catch(() => undefined);
    };

    const handleUnauthorized = (): void => setAuthOpen(true);

    document.addEventListener("queue_updated", handleQueueUpdated);
    document.addEventListener("crash_discovered", handleCrashDiscovered);
    window.addEventListener("arena:unauthorized", handleUnauthorized);

    return () => {
      cancelled = true;
      offStatus();
      offTelemetry();
      document.removeEventListener("queue_updated", handleQueueUpdated);
      document.removeEventListener("crash_discovered", handleCrashDiscovered);
      window.removeEventListener("arena:unauthorized", handleUnauthorized);
      arenaWs.disconnect();
    };
  }, []);

  useEffect(() => {
    if (wsStatus === "unauthorized") {
      setAuthOpen(true);
    }
  }, [wsStatus]);

  useEffect(() => {
    if (!campaignMeta) {
      return;
    }
    setMaxWorkers(campaignMeta.max_workers ?? DEFAULT_MAX_WORKERS);
    setMemLimitMb(campaignMeta.mem_limit_mb ?? DEFAULT_MEM_LIMIT_MB);
    setTargets(campaignMeta.targets ?? []);
    if (campaignMeta.mode === "replay") {
      setIsReplay(true);
    }
  }, [campaignMeta]);

  useEffect(() => {
    try {
      window.localStorage.setItem(RAIL_STORAGE_KEY, railCollapsed ? "1" : "0");
    } catch {
      /* ignore storage failures */
    }
  }, [railCollapsed]);

  useEffect(() => {
    const handler = (e: KeyboardEvent): void => {
      if (isEditableTarget(e.target)) {
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) {
        return;
      }

      const key = e.key;
      if (/^[1-8]$/.test(key)) {
        const tab = TAB_ORDER[Number(key) - 1];
        if (tab) {
          setActiveTab(tab);
        }
        return;
      }
      if (key === "[") {
        setRailCollapsed((prev) => !prev);
      } else if (key === "l") {
        setLogsOpen(!logsOpen);
      } else if (key === "?") {
        setGlossaryOpen((prev) => !prev);
      } else if (key === "Escape") {
        setGlossaryOpen(false);
        setLogsOpen(false);
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [logsOpen, setActiveTab, setLogsOpen]);

  const renderActiveView = (): ReactElement | null => {
    switch (activeTab) {
      case "overview":
        return (
          <OverviewView
            aggregate={overviewAggregate}
            workers={overviewWorkers}
            crashes={overviewCrashes}
            timeSeries={overviewTimeSeries}
            selectedTargetId={selectedTargetId}
          />
        );
      case "queue":
        return (
          <QueueView
            isReplay={isReplay}
            onQueueChanged={() => {
              fetchQueue()
                .then((snapshot) => setQueueSnapshot(snapshot))
                .catch(() => undefined);
            }}
          />
        );
      case "coverage":
        return <CoverageView targets={targets} isReplay={isReplay} />;
      case "crashes":
        return <CrashesView isReplay={isReplay} />;
      case "corpus":
        return <CorpusView targets={corpusNodesTargets} isReplay={isReplay} />;
      case "synthesis":
        return <SeedSynthesisView targets={targets} isReplay={isReplay} />;
      case "compare":
        return <CompareView currentCampaignId={campaignId} />;
      case "nodes":
        return <NodesView targets={corpusNodesTargets} isReplay={isReplay} />;
      default:
        return null;
    }
  };

  return (
    <div
      className="flex min-h-screen flex-col bg-[var(--bg-canvas)] text-[var(--text-primary)]"
      data-mem-limit-mb={memLimitMb}
    >
      <TopHeader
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
        queueBuildingCount={
          (queueSnapshot?.items ?? []).filter((item) => String(readText(item, "status")) === "building")
            .length
        }
        surface={surface}
        accent={accent}
        onChangeSurface={setSurface}
        onChangeAccent={setAccent}
        onOpenHelp={() => setGlossaryOpen(true)}
        onToggleLogs={() => setLogsOpen(!logsOpen)}
        logsOpen={logsOpen}
        onReplayLoaded={() => setIsReplay(true)}
      />
      <div className="flex flex-1 min-h-0">
        <WorkspaceRail
          collapsed={railCollapsed}
          onToggleCollapse={() => setRailCollapsed((prev) => !prev)}
          targets={railTargets}
          batches={batches}
          selectedBatch={selectedBatch}
          onSelectBatch={setSelectedBatch}
          selectedTargetId={selectedTargetId}
          onSelectTarget={setSelectedTargetId}
          onAddFolder={() => setActiveTab("queue")}
          activeWorkers={activeWorkers}
          hostCpuCores={effectiveHostCpuCores}
          hostRamUsedMb={hostRamUsedMb}
          hostRamTotalMb={hostRamTotalMb}
          isReplay={isReplay}
        />
        <main className="flex-1 min-w-0 overflow-auto p-4 lg:p-5">
          <ErrorBoundary viewName={activeTab} resetKey={activeTab}>{renderActiveView()}</ErrorBoundary>
        </main>
      </div>
      <LogsDrawer
        open={logsOpen}
        onToggle={() => setLogsOpen(!logsOpen)}
        initialWorkerFilter={logsWorkerFilter}
      />
      <GlossaryModal open={glossaryOpen} onOpenChange={setGlossaryOpen} />
      <AuthModal
        open={authOpen}
        error={authError}
        onSubmit={(token: string) => void handleAuthSubmit(token)}
      />
    </div>
  );
}
