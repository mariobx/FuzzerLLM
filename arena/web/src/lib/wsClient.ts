import type {
  AggregateTelemetry,
  CampaignReplay,
  CrashSummary,
  LogLine,
  TelemetryPoint,
  WorkerTelemetry,
} from "../types/protocol";

const RING_CAPACITY = 1800;
const WORKER_RING_CAPACITY = 600;
const LOG_RING_CAPACITY = 2000;
const TELEMETRY_HZ = 5;
const MAX_WORKER_RINGS = 256;

export type ConnectionStatus =
  | "connected"
  | "connecting"
  | "disconnected"
  | "unauthorized";

export type WsMessageType =
  | "telemetry_batch"
  | "log_batch"
  | "crash_discovered"
  | "coverage_updated"
  | "corpus_sync_event"
  | "boost_progress"
  | "bisect_progress"
  | "fleet_status"
  | "campaign_status"
  | "replay_status"
  | "replay_report"
  | "minimize_report"
  | "bisect_report"
  | "campaign_diff"
  | "campaign_replay"
  | "host_status"
  | "target_coverage"
  | "campaign_header"
  | "queue_updated"
  | "synthesis_progress"
  | "studio_stage_event"
  | "studio_state_updated"
  | "error";

export interface WsMessage {
  type: WsMessageType;
  payload: unknown;
}

export type TelemetryListener = (data: {
  aggregate: AggregateTelemetry;
  workers: WorkerTelemetry[];
  latest: LatestTelemetry;
}) => void;

export type StatusListener = (status: ConnectionStatus) => void;

export interface LatestTelemetry {
  aggregate: AggregateTelemetry | null;
  workers: WorkerTelemetry[];
  updatedAt: number;
}

interface RingColumn {
  data: Float64Array;
  capacity: number;
}

export class TimeSeriesRing {
  private columns: Record<string, RingColumn>;
  private keys: string[];
  private head = 0;
  private size = 0;

  constructor(keys: string[], capacity: number = RING_CAPACITY) {
    this.keys = keys;
    this.columns = {} as Record<string, RingColumn>;
    for (const key of keys) {
      this.columns[key] = { data: new Float64Array(capacity), capacity };
    }
  }

  get length(): number {
    return this.size;
  }

  get capacity(): number {
    return this.keys.length > 0
      ? this.columns[this.keys[0]].capacity
      : 0;
  }

  append(point: Record<string, number>): void {
    if (this.capacity === 0) {
      return;
    }
    for (const key of this.keys) {
      const column = this.columns[key];
      column.data[this.head] = point[key] ?? 0;
    }
    this.head = (this.head + 1) % this.capacity;
    if (this.size < this.capacity) {
      this.size += 1;
    }
  }

  toUPlotData(keys: string[]): number[][] {
    const result: number[][] = [];
    for (const key of keys) {
      const column = this.columns[key];
      if (!column) {
        result.push(new Array<number>(this.size).fill(0));
        continue;
      }
      const out = new Array<number>(this.size);
      const start =
        this.size >= column.capacity
          ? this.head
          : 0;
      for (let i = 0; i < this.size; i++) {
        out[i] = column.data[(start + i) % column.capacity];
      }
      result.push(out);
    }
    return result;
  }

  clear(): void {
    for (const key of this.keys) {
      this.columns[key].data.fill(0);
    }
    this.head = 0;
    this.size = 0;
  }
}

export class WorkerRingStore {
  private rings = new Map<string, TimeSeriesRing>();
  private capacity: number;
  private keys: string[];

  constructor(keys: string[], capacity: number = WORKER_RING_CAPACITY) {
    this.keys = keys;
    this.capacity = capacity;
  }

  get(workerId: string): TimeSeriesRing {
    let ring = this.rings.get(workerId);
    if (!ring) {
      if (this.rings.size >= MAX_WORKER_RINGS) {
        const firstKey = this.rings.keys().next().value;
        if (firstKey !== undefined) {
          this.rings.delete(firstKey);
        }
      }
      ring = new TimeSeriesRing(this.keys, this.capacity);
      this.rings.set(workerId, ring);
    }
    return ring;
  }

  has(workerId: string): boolean {
    return this.rings.has(workerId);
  }

  get workerIds(): string[] {
    return Array.from(this.rings.keys());
  }

  clear(): void {
    this.rings.clear();
  }
}

export class LogRing {
  private entries: LogLine[];
  private head = 0;
  private size = 0;
  private capacity: number;

  constructor(capacity: number = LOG_RING_CAPACITY) {
    this.capacity = capacity;
    this.entries = new Array<LogLine>(capacity);
  }

  get length(): number {
    return this.size;
  }

  push(entry: LogLine): void {
    this.entries[this.head] = entry;
    this.head = (this.head + 1) % this.capacity;
    if (this.size < this.capacity) {
      this.size += 1;
    }
  }

  pushBatch(entries: LogLine[]): void {
    for (const entry of entries) {
      this.push(entry);
    }
  }

  getAll(): LogLine[] {
    const result: LogLine[] = [];
    const start =
      this.size >= this.capacity ? this.head : 0;
    for (let i = 0; i < this.size; i++) {
      const entry = this.entries[(start + i) % this.capacity];
      if (entry) {
        result.push(entry);
      }
    }
    return result;
  }

  clear(): void {
    this.entries.fill(undefined as unknown as LogLine);
    this.head = 0;
    this.size = 0;
  }
}

function buildWsUrl(): string {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  const host = window.location.host;
  const url = `${protocol}//${host}/ws`;
  const token = sessionStorage.getItem("arena_auth_token");
  if (token) {
    const separator = url.includes("?") ? "&" : "?";
    return `${url}${separator}token=${encodeURIComponent(token)}`;
  }
  return url;
}

export class ArenaWsClient {
  static readonly instance: ArenaWsClient = new ArenaWsClient();

  private ws: WebSocket | null = null;
  private _status: ConnectionStatus = "disconnected";
  private retryCount = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private rafId: number | null = null;
  private pendingTelemetry: Array<{ aggregate: AggregateTelemetry; workers: WorkerTelemetry[] }> = [];
  private shouldConnect = false;
  private started = false;

  private readonly aggregateRing: TimeSeriesRing;
  private readonly workerRings: WorkerRingStore;
  private readonly logRing: LogRing;

  private latestTelemetry: LatestTelemetry = {
    aggregate: null,
    workers: [],
    updatedAt: 0,
  };

  private readonly onTelemetryListeners = new Set<TelemetryListener>();
  private readonly statusListeners = new Set<StatusListener>();
  private readonly logListeners = new Set<(lines: LogLine[]) => void>();

  private constructor() {
    const telemetryKeys = [
      "ts",
      "execsPerSec",
      "covEdges",
      "features",
      "corpusCount",
      "rssMb",
    ];
    this.aggregateRing = new TimeSeriesRing(telemetryKeys);
    this.workerRings = new WorkerRingStore(telemetryKeys);
    this.logRing = new LogRing();
  }

  get status(): ConnectionStatus {
    return this._status;
  }

  get latest(): LatestTelemetry {
    return this.latestTelemetry;
  }

  get aggregateRingData(): TimeSeriesRing {
    return this.aggregateRing;
  }

  get workerRingsData(): WorkerRingStore {
    return this.workerRings;
  }

  get logRingData(): LogRing {
    return this.logRing;
  }

  onTelemetry(listener: TelemetryListener): () => void {
    this.onTelemetryListeners.add(listener);
    return () => this.onTelemetryListeners.delete(listener);
  }

  onStatus(listener: StatusListener): () => void {
    this.statusListeners.add(listener);
    return () => this.statusListeners.delete(listener);
  }

  onLogs(listener: (lines: LogLine[]) => void): () => void {
    this.logListeners.add(listener);
    return () => this.logListeners.delete(listener);
  }

  subscribeTelemetry(onTick: () => void): () => void {
    return this.onTelemetry(() => onTick());
  }

  private setStatus(status: ConnectionStatus): void {
    this._status = status;
    for (const listener of this.statusListeners) {
      listener(status);
    }
  }

  connect(): void {
    if (this.status === "connected" || this.status === "connecting") {
      return;
    }
    this.started = true;
    this.shouldConnect = true;
    this.connectInternal();
  }

  start(): void {
    this.connect();
  }

  disconnect(): void {
    this.shouldConnect = false;
    this.retryCount = 0;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.rafId !== null && typeof window !== "undefined") {
      window.cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
    if (this.ws) {
      try {
        this.ws.onclose = null;
        this.ws.onmessage = null;
        this.ws.onerror = null;
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
    this.setStatus("disconnected");
  }

  private connectInternal(): void {
    if (!this.shouldConnect) {
      return;
    }
    this.setStatus("connecting");
    try {
      this.ws = new WebSocket(buildWsUrl());
    } catch {
      this.scheduleReconnect();
      return;
    }
    const ws = this.ws;
    ws.onopen = (): void => {
      if (ws !== this.ws) {
        return;
      }
      this.retryCount = 0;
      this.setStatus("connected");
    };
    ws.onmessage = (event: MessageEvent): void => {
      this.handleMessage(event.data);
    };
    ws.onclose = (): void => {
      if (ws !== this.ws) {
        return;
      }
      this.setStatus("disconnected");
      if (this.shouldConnect) {
        this.scheduleReconnect();
      }
    };
    ws.onerror = (): void => {
      if (ws !== this.ws) {
        return;
      }
      // errors are followed by close; let close handler drive state
    };
  }

  private scheduleReconnect(): void {
    if (!this.shouldConnect) {
      return;
    }
    const delay = Math.min(
      500 * Math.pow(1.6, this.retryCount),
      8000,
    );
    this.retryCount += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connectInternal();
    }, delay);
  }

  private handleMessage(raw: string): void {
    let message: WsMessage;
    try {
      message = JSON.parse(raw) as WsMessage;
    } catch {
      return;
    }
    const body = (message as any).payload ?? message;
    const type = (message.type as WsMessageType) ?? (body?.type as WsMessageType);

    switch (type) {
      case "telemetry_batch":
        this.handleTelemetryBatch({
          aggregate: {
            ...body.aggregate,
            campaign_state: body.campaign_state ?? body.aggregate?.campaign_state,
            elapsed_secs: body.elapsed_secs ?? body.aggregate?.elapsed_secs,
            duration_limit_secs: body.duration_limit_secs ?? body.aggregate?.duration_limit_secs,
            ts_ms: body.ts_ms ?? body.aggregate?.ts_ms,
          },
          workers: body.workers ?? [],
        } as {
          aggregate: AggregateTelemetry;
          workers: WorkerTelemetry[];
        });
        break;
      case "log_batch": {
        const lines = Array.isArray(body.lines) ? body.lines : Array.isArray(body) ? body : [];
        this.handleLogBatch(lines as LogLine[]);
        break;
      }
      case "crash_discovered":
        this.dispatchEvent("crash_discovered", body.crash ?? body);
        break;
      case "coverage_updated":
        this.dispatchEvent("coverage_updated", body);
        break;
      case "corpus_sync_event":
        this.dispatchEvent("corpus_sync_event", {
          ...body,
          seeds_added: body.seeds_added ?? body.seeds_copied ?? 0,
        });
        break;
      case "boost_progress":
        this.dispatchEvent("boost_progress", body);
        break;
      case "bisect_progress":
        this.dispatchEvent("bisect_progress", body);
        break;
      case "fleet_status":
        this.dispatchEvent("fleet_status", body);
        break;
      case "queue_updated":
        this.dispatchEvent("queue_updated", body.snapshot ?? body);
        break;
      case "synthesis_progress":
        this.dispatchEvent("synthesis_progress", body.event ?? body);
        break;
      default:
        this.dispatchEvent(type, body);
    }
  }

  private handleTelemetryBatch(payload: {
    aggregate: AggregateTelemetry;
    workers: WorkerTelemetry[];
  }): void {
    const { aggregate, workers } = payload;
    const rssMb = workers.reduce((peak, w) => Math.max(peak, w.rss_mb), 0);
    const tsMs = (aggregate as AggregateTelemetry & { ts_ms?: number }).ts_ms ?? workers[0]?.ts_ms ?? Date.now();
    const point = {
      ts: tsMs / 1000,
      execsPerSec: aggregate.execs_per_sec,
      covEdges: aggregate.cov_edges,
      features: aggregate.features,
      corpusCount: aggregate.corpus_count,
      rssMb,
    };

    this.aggregateRing.append(point);
    for (const worker of workers) {
      const workerPoint = {
        ts: worker.ts_ms ?? point.ts,
        execsPerSec: worker.execs_per_sec,
        covEdges: worker.cov_edges,
        features: worker.features,
        corpusCount: worker.corpus_count,
        rssMb: worker.rss_mb,
      };
      this.workerRings.get(worker.worker_id).append(workerPoint);
    }
    this.latestTelemetry = {
      aggregate,
      workers,
      updatedAt: Date.now(),
    };
    this.pendingTelemetry.push({ aggregate, workers });
    if (this.pendingTelemetry.length > 120) {
      this.pendingTelemetry = this.pendingTelemetry.slice(-120);
    }
    this.scheduleFlush(aggregate, workers);
  }

  private scheduleFlush(
    aggregate: AggregateTelemetry,
    workers: WorkerTelemetry[],
  ): void {
    if (this.rafId !== null && typeof window !== "undefined") {
      return;
    }
    this.rafId = window.requestAnimationFrame(() => {
      this.rafId = null;
      const latest = this.latestTelemetry;
      const queued = this.pendingTelemetry.splice(0);
      const batches = queued.length > 0
        ? queued
        : [{ aggregate: latest.aggregate ?? aggregate, workers: latest.workers ?? workers }];
      for (const batch of batches) {
        for (const listener of this.onTelemetryListeners) {
          listener({
            aggregate: batch.aggregate,
            workers: batch.workers,
            latest,
          });
        }
      }
    });
  }

  private handleLogBatch(entries: LogLine[]): void {
    if (entries && entries.length > 0) {
      this.logRing.pushBatch(entries);
      for (const listener of this.logListeners) {
        listener(entries);
      }
    }
  }

  private dispatchEvent(type: string, payload: unknown): void {
    const event = new CustomEvent(type, { detail: payload });
    if (typeof document !== "undefined") {
      document.dispatchEvent(event);
    }
  }

  loadReplayPoints(points: TelemetryPoint[] | any[]): void {
    if (!Array.isArray(points)) return;

    this.aggregateRing.clear();
    this.workerRings.clear();
    this.logRing.clear();

    // Handle both snapshots (with aggregate/workers) and flat points
    const processedPoints = points.map((p) => {
      if (p.aggregate && p.workers) {
        // It's a snapshot
        return {
          ts_ms: p.aggregate.ts_ms ?? 0,
          execs_per_sec: p.aggregate.execs_per_sec ?? 0,
          cov_edges: p.aggregate.cov_edges ?? 0,
          features: p.aggregate.features ?? 0,
          corpus_count: p.aggregate.corpus_count ?? 0,
          stability_pct: p.aggregate.stability_pct ?? 0,
          workers: p.workers ?? [],
        };
      }
      // It's a flat point
      return {
        ts_ms: p.ts_ms ?? 0,
        execs_per_sec: p.execs_per_sec ?? 0,
        cov_edges: p.cov_edges ?? 0,
        features: p.features ?? 0,
        corpus_count: p.corpus_count ?? 0,
        stability_pct: p.stability_pct ?? 0,
        workers: [],
      };
    });

    for (const p of processedPoints) {
      this.aggregateRing.append({
        ts: p.ts_ms / 1000,
        execsPerSec: p.execs_per_sec,
        covEdges: p.cov_edges,
        features: p.features,
        corpusCount: p.corpus_count,
        rssMb: 0,
      });

      for (const w of p.workers) {
        this.workerRings.get(w.worker_id).append({
          ts: w.ts_ms / 1000,
          execsPerSec: w.execs_per_sec,
          covEdges: w.cov_edges,
          features: w.features,
          corpusCount: w.corpus_count,
          rssMb: w.rss_mb,
        });
      }
    }

    const last = processedPoints[processedPoints.length - 1];
    this.latestTelemetry = {
      aggregate: {
        execs_per_sec: last?.execs_per_sec ?? 0,
        total_execs: 0,
        cov_edges: last?.cov_edges ?? 0,
        features: last?.features ?? 0,
        corpus_count: last?.corpus_count ?? 0,
        corpus_bytes: 0,
        unique_crashes: 0,
        stability_pct: last?.stability_pct ?? 0,
        plateau_secs: 0,
        anomalies: [],
      },
      workers: [],
      updatedAt: Date.now(),
    };

    // Flush telemetry listeners to trigger UI re-render
    this.scheduleFlush(this.latestTelemetry.aggregate!, []);
  }

  loadReplay(campaign: CampaignReplay): void {
    this.loadReplayPoints(campaign.points);
  }

  replayCrashes(crashes: CrashSummary[]): void {
    this.dispatchEvent("crash_discovered", crashes);
  }
}

export const arenaWs = ArenaWsClient.instance;
