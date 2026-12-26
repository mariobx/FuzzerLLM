import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Select, Switch } from "@radix-ui/themes";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  Eye,
  FileText,
  Folder,
  HelpCircle,
  RefreshCw,
  RotateCcw,
  Trash2,
} from "lucide-react";

import { useWorkspace } from "../lib/workspaceContext";
import * as apiModule from "../lib/api";

export interface QueueViewProps {
  isReplay: boolean;
  onQueueChanged?: () => void;
}

export type QueueItemStatus =
  | "building"
  | "ready"
  | "running"
  | "failed"
  | "paused"
  | "completed";

export type QueuePolicyKind =
  | "fair_time_slice"
  | "ucb1"
  | "ucb1_adaptive"
  | "manual_pin";

export interface QueueSource {
  id: string;
  label: string;
  path: string;
  watch: boolean;
  harnessCount?: number;
  lastScannedAt?: string | null;
}

export interface QueueItem {
  id: string;
  status: QueueItemStatus;
  batch: string;
  target: string;
  targetId?: string;
  lang: string;
  priority: number;
  enabled: boolean;
  execs: number;
  edges: number;
  crashes: number;
  buildLog?: string;
  buildStderr?: string;
  error?: string;
  sourceId?: string;
  updatedAt?: string;
}

export interface QueuePolicyConfig {
  policy: QueuePolicyKind;
  timeSliceSecs: number;
  buildSlots: number;
}

export interface QueueState {
  sources: QueueSource[];
  items: QueueItem[];
  policy: QueuePolicyConfig;
}

type AnyFn = (...args: unknown[]) => unknown;
type ScopeMode = "selected" | "highlight";
type SortKey = "target" | "status" | "priority" | "execs" | "edges" | "crashes";

const DEFAULT_POLICY: QueuePolicyConfig = {
  policy: "fair_time_slice",
  timeSliceSecs: 60,
  buildSlots: 4,
};

const POLL_INTERVAL_MS = 5000;
const MIN_BUILD_SLOTS = 1;
const MAX_BUILD_SLOTS = 16;

const STATUS_TONE: Record<QueueItemStatus, "warn" | "ok" | "info" | "err" | "idle"> = {
  building: "warn",
  ready: "ok",
  running: "info",
  failed: "err",
  paused: "idle",
  completed: "ok",
};

const STATUS_LABEL: Record<QueueItemStatus, string> = {
  building: "Building",
  ready: "Ready",
  running: "Running",
  failed: "Failed",
  paused: "Paused",
  completed: "Completed",
};

const STATUS_COLOR: Record<"warn" | "ok" | "info" | "err" | "idle", string> = {
  ok: "var(--status-ok)",
  warn: "var(--status-warn)",
  err: "var(--status-err)",
  info: "var(--status-info)",
  idle: "var(--status-idle)",
};

const POLICY_OPTIONS: Array<{ value: QueuePolicyKind; label: string }> = [
  { value: "fair_time_slice", label: "Fair Time-Slice" },
  { value: "ucb1", label: "Smart Auto-Focus (UCB1)" },
  { value: "manual_pin", label: "Manual Pin" },
];

function policyBlurb(policy: QueuePolicyKind): string {
  switch (policy) {
    case "ucb1":
    case "ucb1_adaptive":
      return "Automatically gives more CPU cores to targets discovering new coverage or crashes, while still sampling quieter targets.";
    case "fair_time_slice":
      return "Rotates CPU cores evenly across every enabled target in fixed time slices.";
    case "manual_pin":
      return "Runs only the exact worker counts you pin per target.";
    default:
      return "";
  }
}

function joinClasses(...classes: Array<string | false | null | undefined>): string {
  return classes.filter(Boolean).join(" ");
}

function apiFn(name: string): AnyFn | undefined {
  const record = apiModule as unknown as Record<string, unknown>;
  const candidate = record[name];
  return typeof candidate === "function" ? (candidate as AnyFn) : undefined;
}

function apiBaseUrl(): string {
  const record = apiModule as unknown as Record<string, unknown>;
  const raw = record.API_BASE_URL ?? record.API_BASE ?? record.API_URL;
  if (typeof raw === "string") {
    return raw.replace(/\/+$/, "");
  }
  return "";
}

async function fetchJson(path: string, init?: RequestInit): Promise<unknown> {
  const response = await fetch(`${apiBaseUrl()}${path}`, {
    credentials: "same-origin",
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  if (!response.ok) {
    throw new Error(`Request failed with status ${response.status}`);
  }
  if (response.status === 204) {
    return null;
  }
  return response.json();
}

/** Calls a named API helper when present, otherwise falls back to HTTP. */
async function request(
  fnName: string,
  args: unknown[],
  path: string,
  method: "GET" | "POST" | "PATCH" | "DELETE",
  body?: unknown,
): Promise<unknown> {
  const fn = apiFn(fnName);
  if (fn) {
    return Promise.resolve(fn(...args));
  }
  return fetchJson(path, {
    method,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

function asRecord(value: unknown): Record<string, unknown> {
  if (value !== null && typeof value === "object") {
    return value as Record<string, unknown>;
  }
  return {};
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function asNumber(value: unknown, fallback = 0): number {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return fallback;
}

function asBoolean(value: unknown, fallback = false): boolean {
  if (typeof value === "boolean") {
    return value;
  }
  if (value === 1 || value === "1" || value === "true") {
    return true;
  }
  if (value === 0 || value === "0" || value === "false") {
    return false;
  }
  return fallback;
}

function normalizeStatus(value: unknown): QueueItemStatus {
  const raw = asString(value, "ready").toLowerCase();
  if (
    raw === "building" ||
    raw === "ready" ||
    raw === "running" ||
    raw === "failed" ||
    raw === "paused" ||
    raw === "completed"
  ) {
    return raw;
  }
  if (raw === "queued" || raw === "pending") return "ready";
  if (raw === "error") return "failed";
  if (raw === "done" || raw === "finished") return "completed";
  return "ready";
}

function normalizePolicyKind(value: unknown): QueuePolicyKind {
  const raw = asString(value, "fair_time_slice").toLowerCase();
  if (raw === "fair_time_slice" || raw === "fair") return "fair_time_slice";
  if (raw === "ucb1_adaptive" || raw === "ucb1") return "ucb1";
  if (raw === "manual_pin" || raw === "manual") return "manual_pin";
  return "fair_time_slice";
}

function normalizeSource(raw: unknown, index: number): QueueSource {
  const record = asRecord(raw);
  const path = asString(record.path ?? record.directory ?? record.dir);
  const label = asString(
    record.label ?? record.name,
    path || `Folder ${index + 1}`,
  );
  return {
    id: asString(record.id ?? record.source_id, `source-${index}`),
    label,
    path,
    watch: asBoolean(record.watch ?? record.watch_enabled ?? record.live, false),
    harnessCount:
      record.harness_count !== undefined || record.harnessCount !== undefined
        ? asNumber(record.harness_count ?? record.harnessCount, 0)
        : undefined,
    lastScannedAt:
      asString(record.last_scanned_at ?? record.lastScannedAt, "") || null,
  };
}

function normalizeItem(raw: unknown, index: number): QueueItem {
  const record = asRecord(raw);
  const target = asString(record.target ?? record.target_name ?? record.name);
  const buildLog = asString(
    record.build_log ?? record.buildLog ?? record.stderr ?? record.error,
    "",
  );
  return {
    id: asString(record.id ?? record.item_id, `item-${index}`),
    status: normalizeStatus(record.status ?? record.state),
    batch: asString(record.batch ?? record.batch_label ?? record.batch_id ?? record.group, "default"),
    target,
    targetId: asString(record.target_id ?? record.targetId, target) || undefined,
    lang: asString(record.lang ?? record.language, "unknown"),
    priority: asNumber(record.priority, 0),
    enabled: asBoolean(record.enabled, true),
    execs: asNumber(record.execs ?? record.execs_total ?? record.total_execs, 0),
    edges: asNumber(record.edges ?? record.cov_edges ?? record.coverage_edges, 0),
    crashes: asNumber(record.crashes ?? record.crashes_found ?? record.crash_count, 0),
    buildLog: buildLog || undefined,
    buildStderr:
      asString(record.build_stderr ?? record.buildStderr, "") || undefined,
    error: asString(record.error, "") || undefined,
    sourceId: asString(record.source_id ?? record.sourceId, "") || undefined,
    updatedAt: asString(record.updated_at ?? record.updatedAt, "") || undefined,
  };
}

function normalizePolicy(raw: unknown): QueuePolicyConfig {
  const record = asRecord(raw);
  const slots = asNumber(
    record.build_slots ?? record.buildSlots ?? record.slots,
    DEFAULT_POLICY.buildSlots,
  );
  return {
    policy: normalizePolicyKind(record.policy ?? record.kind ?? record.mode),
    timeSliceSecs: asNumber(
      record.time_slice_secs ??
        record.timeSliceSecs ??
        record.time_slice ??
        record.slice_secs,
      DEFAULT_POLICY.timeSliceSecs,
    ),
    buildSlots: Math.min(
      MAX_BUILD_SLOTS,
      Math.max(MIN_BUILD_SLOTS, Math.round(slots)),
    ),
  };
}

function normalizeQueueState(raw: unknown): QueueState {
  const record = asRecord(raw);
  const rawSources = Array.isArray(record.sources)
    ? record.sources
    : Array.isArray(record.watched_folders)
      ? record.watched_folders
      : [];
  const rawItems = Array.isArray(record.items)
    ? record.items
    : Array.isArray(record.queue)
      ? record.queue
      : [];
  return {
    sources: rawSources.map(normalizeSource),
    items: rawItems.map(normalizeItem),
    policy: normalizePolicy(record.policy ?? record.scheduling_policy ?? record),
  };
}

async function loadQueueState(): Promise<QueueState> {
  const candidates = [
    "getQueueState",
    "fetchQueueState",
    "getQueue",
    "fetchQueue",
    "listQueue",
  ];
  for (const name of candidates) {
    const fn = apiFn(name);
    if (fn) {
      const result = await Promise.resolve(fn());
      return normalizeQueueState(result);
    }
  }
  const result = await fetchJson("/api/v1/queue");
  return normalizeQueueState(result);
}

function targetKey(item: QueueItem): string {
  return item.targetId ?? item.target;
}

/* ----------------------------- Glass wrappers ----------------------------- */

function GlassCard({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div
      className={joinClasses(
        "arena-glass rounded-xl border border-[var(--border-subtle)] p-4",
        className,
      )}
    >
      {children}
    </div>
  );
}

function KpiTile({
  label,
  value,
  tone,
}: {
  label: string;
  value: string | number;
  tone?: "warn" | "ok" | "info" | "err" | "idle";
}) {
  return (
    <GlassCard className="flex flex-col gap-1 p-3">
      <span className="text-[11px] uppercase tracking-wide text-[var(--text-muted)]">
        {label}
      </span>
      <span
        className="font-mono text-lg"
        style={tone ? { color: STATUS_COLOR[tone] } : undefined}
      >
        {value}
      </span>
    </GlassCard>
  );
}

function TooltipHint({
  text,
  children,
}: {
  text: string;
  children?: React.ReactNode;
}) {
  return (
    <span className="group relative inline-flex items-center">
      {children ?? (
        <HelpCircle
          aria-label={text}
          className="h-3.5 w-3.5 text-[var(--text-muted)]"
        />
      )}
      <span
        role="tooltip"
        className="pointer-events-none absolute left-1/2 top-full z-50 mt-1 hidden w-max max-w-[230px] -translate-x-1/2 rounded-md border border-[var(--border-subtle)] arena-glass px-2 py-1 text-[11px] leading-snug text-[var(--text-primary)] group-hover:block"
      >
        {text}
      </span>
    </span>
  );
}

/* --------------------------------- View ---------------------------------- */

export function QueueView({ isReplay, onQueueChanged }: QueueViewProps) {
  const { selectedTargetId, setSelectedTargetId } = useWorkspace();

  const [queue, setQueue] = useState<QueueState>({
    sources: [],
    items: [],
    policy: DEFAULT_POLICY,
  });
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [scopeMode, setScopeMode] = useState<ScopeMode>("selected");
  const [sortKey, setSortKey] = useState<SortKey>("priority");
  const [sortDesc, setSortDesc] = useState<boolean>(true);
  const [newSourcePath, setNewSourcePath] = useState<string>("");
  const [newSourceLabel, setNewSourceLabel] = useState<string>("");
  const [newSourceWatch, setNewSourceWatch] = useState<boolean>(false);

  const refresh = useCallback(async () => {
    try {
      const next = await loadQueueState();
      setQueue(next);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load queue");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const id = window.setInterval(() => {
      void refresh();
    }, POLL_INTERVAL_MS);
    return () => window.clearInterval(id);
  }, [refresh]);

  const runMutation = useCallback(
    async (
      fnName: string,
      args: unknown[],
      path: string,
      method: "POST" | "PATCH" | "DELETE",
      body?: unknown,
    ) => {
      if (isReplay) return;
      setBusy(true);
      try {
        await request(fnName, args, path, method, body);
        await refresh();
        onQueueChanged?.();
        setError(null);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Request failed");
      } finally {
        setBusy(false);
      }
    },
    [isReplay, refresh, onQueueChanged],
  );

  const handlePolicyChange = useCallback(
    (value: string) => {
      const next = normalizePolicyKind(value);
      void runMutation(
        "setQueuePolicy",
        [next],
        "/api/v1/queue/policy",
        "POST",
        { policy: next },
      );
    },
    [runMutation],
  );

  const handleToggleItem = useCallback(
    (item: QueueItem, enabled: boolean) => {
      void runMutation(
        "setQueueItemEnabled",
        [item.id, enabled],
        `/api/v1/queue/items/${encodeURIComponent(item.id)}`,
        "PATCH",
        { enabled },
      );
    },
    [runMutation],
  );

  const handleRemoveSource = useCallback(
    (source: QueueSource) => {
      void runMutation(
        "removeQueueSource",
        [source.id],
        `/api/v1/queue/sources/${encodeURIComponent(source.id)}`,
        "DELETE",
      );
    },
    [runMutation],
  );

  const handleAddSource = useCallback(() => {
    const path = newSourcePath.trim();
    if (!path) return;
    const label = newSourceLabel.trim() || path.split("/").filter(Boolean).pop() || path;
    void runMutation(
      "addQueueSource",
      [{ path, label, watch: newSourceWatch }],
      "/api/v1/queue/sources",
      "POST",
      { path, label, watch: newSourceWatch },
    ).then(() => {
      setNewSourcePath("");
      setNewSourceLabel("");
      setNewSourceWatch(false);
    });
  }, [newSourcePath, newSourceLabel, newSourceWatch, runMutation]);

  const handleTargetClick = useCallback(
    (item: QueueItem) => {
      setSelectedTargetId(item.targetId ?? item.target);
    },
    [setSelectedTargetId],
  );

  const handleSort = useCallback(
    (key: SortKey) => {
      if (key === sortKey) {
        setSortDesc((prev) => !prev);
      } else {
        setSortKey(key);
        setSortDesc(true);
      }
    },
    [sortKey],
  );

  const visibleItems = useMemo(() => {
    const scoped =
      selectedTargetId !== null && scopeMode === "selected"
        ? queue.items.filter((item) => targetKey(item) === selectedTargetId)
        : queue.items;
    const sorted = [...scoped].sort((a, b) => {
      let diff = 0;
      switch (sortKey) {
        case "target":
          diff = a.target.localeCompare(b.target);
          break;
        case "status":
          diff = STATUS_LABEL[a.status].localeCompare(STATUS_LABEL[b.status]);
          break;
        case "priority":
          diff = a.priority - b.priority;
          break;
        case "execs":
          diff = a.execs - b.execs;
          break;
        case "edges":
          diff = a.edges - b.edges;
          break;
        case "crashes":
          diff = a.crashes - b.crashes;
          break;
      }
      return sortDesc ? -diff : diff;
    });
    return sorted;
  }, [queue.items, selectedTargetId, scopeMode, sortKey, sortDesc]);

  const totals = useMemo(() => {
    return queue.items.reduce(
      (acc, item) => {
        acc.execs += item.execs;
        acc.edges += item.edges;
        acc.crashes += item.crashes;
        if (item.enabled) acc.enabled += 1;
        return acc;
      },
      { execs: 0, edges: 0, crashes: 0, enabled: 0 },
    );
  }, [queue.items]);

  const scopeActive = selectedTargetId !== null;
  const scopeHiddenCount =
    scopeActive && scopeMode === "selected"
      ? queue.items.length - visibleItems.length
      : 0;

  const sortHeader = (key: SortKey, label: string) => (
    <button
      type="button"
      onClick={() => handleSort(key)}
      className="inline-flex items-center gap-1 text-left text-[11px] uppercase tracking-wide text-[var(--text-muted)] hover:text-[var(--text-primary)]"
    >
      {label}
      {sortKey === key ? (
        sortDesc ? (
          <ArrowDown className="h-3 w-3" />
        ) : (
          <ArrowUp className="h-3 w-3" />
        )
      ) : null}
    </button>
  );

  return (
    <div className="flex flex-col gap-4 p-4">
      {error ? (
        <GlassCard className="flex items-center gap-2 text-sm text-[var(--status-err)]">
          <AlertTriangle className="h-4 w-4" />
          <span>{error}</span>
        </GlassCard>
      ) : null}

      {/* KPI row */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <KpiTile label="Targets" value={queue.items.length} />
        <KpiTile label="Enabled" value={totals.enabled} tone="ok" />
        <KpiTile label="Total Execs" value={totals.execs.toLocaleString()} tone="info" />
        <KpiTile label="Edges" value={totals.edges.toLocaleString()} />
        <KpiTile label="Crashes" value={totals.crashes} tone="err" />
      </div>

      {/* Scheduling policy */}
      <GlassCard className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-sm font-medium text-[var(--text-primary)]">
            Scheduling Policy
          </span>
          <Select.Root
            value={queue.policy.policy === "ucb1_adaptive" ? "ucb1" : queue.policy.policy}
            onValueChange={handlePolicyChange}
            disabled={isReplay || busy}
          >
            <Select.Trigger aria-label="Scheduling policy" />
            <Select.Content>
              {POLICY_OPTIONS.map((opt) => (
                <Select.Item key={opt.value} value={opt.value}>
                  {opt.label}
                </Select.Item>
              ))}
            </Select.Content>
          </Select.Root>
          <TooltipHint text="Controls how CPU worker slots are distributed across targets." />
          <button
            type="button"
            onClick={() => void refresh()}
            className="ml-auto inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          >
            <RefreshCw className={joinClasses("h-3.5 w-3.5", loading && "animate-spin")} />
            Refresh
          </button>
        </div>
        <p className="text-xs text-[var(--text-muted)]">
          {policyBlurb(queue.policy.policy)}
        </p>
      </GlassCard>

      {/* Targets table */}
      <GlassCard className="flex flex-col gap-3 p-0">
        {scopeActive ? (
          <div className="flex flex-wrap items-center gap-3 border-b border-[var(--border-subtle)] px-4 py-3">
            <span className="text-sm text-[var(--text-primary)]">
              Focused on target:{" "}
              <span className="font-mono text-[var(--accent)]">{selectedTargetId}</span>
            </span>
            <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
              <button
                type="button"
                onClick={() => setScopeMode("selected")}
                className={joinClasses(
                  "rounded-md px-2 py-1",
                  scopeMode === "selected"
                    ? "text-[var(--text-primary)]"
                    : "hover:text-[var(--text-primary)]",
                )}
              >
                Show Selected Only
              </button>
              <span aria-hidden>·</span>
              <button
                type="button"
                onClick={() => setScopeMode("highlight")}
                className={joinClasses(
                  "rounded-md px-2 py-1",
                  scopeMode === "highlight"
                    ? "text-[var(--text-primary)]"
                    : "hover:text-[var(--text-primary)]",
                )}
              >
                Highlight in Full Queue
              </button>
            </div>
            {scopeHiddenCount > 0 ? (
              <span className="text-xs text-[var(--text-muted)]">
                {scopeHiddenCount} hidden
              </span>
            ) : null}
            <button
              type="button"
              onClick={() => setSelectedTargetId(null)}
              className="ml-auto inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Back to All
            </button>
          </div>
        ) : null}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-[var(--border-subtle)]">
                <th className="px-4 py-2">{sortHeader("target", "Target")}</th>
                <th className="px-4 py-2">{sortHeader("status", "Status")}</th>
                <th className="px-4 py-2 text-[11px] uppercase tracking-wide text-[var(--text-muted)]">
                  Lang
                </th>
                <th className="px-4 py-2 text-[11px] uppercase tracking-wide text-[var(--text-muted)]">
                  Batch
                </th>
                <th className="px-4 py-2">{sortHeader("priority", "Priority")}</th>
                <th className="px-4 py-2">{sortHeader("execs", "Execs")}</th>
                <th className="px-4 py-2">{sortHeader("edges", "Edges")}</th>
                <th className="px-4 py-2">{sortHeader("crashes", "Crashes")}</th>
                <th className="px-4 py-2 text-[11px] uppercase tracking-wide text-[var(--text-muted)]">
                  Enabled
                </th>
              </tr>
            </thead>
            <tbody>
              {visibleItems.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-6 text-center text-[var(--text-muted)]">
                    {loading ? "Loading queue…" : "No targets in queue."}
                  </td>
                </tr>
              ) : (
                visibleItems.map((item) => {
                  const isSelected =
                    selectedTargetId !== null && targetKey(item) === selectedTargetId;
                  const tone = STATUS_TONE[item.status];
                  return (
                    <tr
                      key={item.id}
                      className={joinClasses(
                        "border-b border-[var(--border-subtle)] last:border-b-0",
                        isSelected && "bg-[var(--accent-soft)]",
                        !item.enabled && "opacity-60",
                      )}
                      data-selected={isSelected ? "true" : undefined}
                    >
                      <td className="px-4 py-2">
                        <button
                          type="button"
                          onClick={() => handleTargetClick(item)}
                          className="font-mono text-[var(--text-primary)] hover:underline"
                        >
                          {item.target}
                        </button>
                        {item.error ? (
                          <TooltipHint text={item.error}>
                            <FileText className="ml-2 inline h-3.5 w-3.5 text-[var(--status-err)]" />
                          </TooltipHint>
                        ) : null}
                      </td>
                      <td className="px-4 py-2">
                        <span
                          className="inline-flex items-center gap-1.5 text-xs"
                          style={{ color: STATUS_COLOR[tone] }}
                        >
                          <span
                            className="h-1.5 w-1.5 rounded-full"
                            style={{ backgroundColor: STATUS_COLOR[tone] }}
                          />
                          {STATUS_LABEL[item.status]}
                        </span>
                      </td>
                      <td className="px-4 py-2 text-xs text-[var(--text-muted)]">{item.lang}</td>
                      <td className="px-4 py-2 text-xs text-[var(--text-muted)]">{item.batch}</td>
                      <td className="px-4 py-2 font-mono text-xs">{item.priority}</td>
                      <td className="px-4 py-2 font-mono text-xs">{item.execs.toLocaleString()}</td>
                      <td className="px-4 py-2 font-mono text-xs">{item.edges.toLocaleString()}</td>
                      <td className="px-4 py-2 font-mono text-xs">{item.crashes}</td>
                      <td className="px-4 py-2">
                        <Switch
                          size="1"
                          checked={item.enabled}
                          disabled={isReplay || busy}
                          onCheckedChange={(checked) => handleToggleItem(item, checked)}
                          aria-label={`Enable ${item.target}`}
                        />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </GlassCard>

      {/* Watched sources */}
      <GlassCard className="flex flex-col gap-3">
        <div className="flex items-center gap-2">
          <Folder className="h-4 w-4 text-[var(--text-muted)]" />
          <span className="text-sm font-medium text-[var(--text-primary)]">Sources</span>
          <TooltipHint text="Folders scanned for harnesses. Watched folders rescan automatically." />
        </div>

        {queue.sources.length === 0 ? (
          <p className="text-xs text-[var(--text-muted)]">No sources configured.</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {queue.sources.map((source) => (
              <li
                key={source.id}
                className="flex flex-wrap items-center gap-3 rounded-md border border-[var(--border-subtle)] px-3 py-2 text-xs"
              >
                <Eye
                  className={joinClasses(
                    "h-3.5 w-3.5",
                    source.watch ? "text-[var(--status-ok)]" : "text-[var(--text-muted)]",
                  )}
                />
                <span className="text-[var(--text-primary)]">{source.label}</span>
                <span className="font-mono text-[var(--text-muted)]">{source.path}</span>
                {source.harnessCount !== undefined ? (
                  <span className="text-[var(--text-muted)]">
                    {source.harnessCount} harnesses
                  </span>
                ) : null}
                <button
                  type="button"
                  onClick={() => handleRemoveSource(source)}
                  disabled={isReplay || busy}
                  className="ml-auto inline-flex items-center gap-1 text-[var(--text-muted)] hover:text-[var(--status-err)] disabled:opacity-50"
                  aria-label={`Remove ${source.label}`}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </li>
            ))}
          </ul>
        )}

        <div className="flex flex-wrap items-end gap-2 border-t border-[var(--border-subtle)] pt-3">
          <input
            value={newSourcePath}
            onChange={(e) => setNewSourcePath(e.target.value)}
            placeholder="/path/to/harnesses"
            disabled={isReplay}
            className="min-w-[220px] flex-1 rounded-md border border-[var(--border-subtle)] bg-transparent px-2 py-1 font-mono text-xs text-[var(--text-primary)]"
          />
          <input
            value={newSourceLabel}
            onChange={(e) => setNewSourceLabel(e.target.value)}
            placeholder="Label"
            disabled={isReplay}
            className="w-40 rounded-md border border-[var(--border-subtle)] bg-transparent px-2 py-1 text-xs text-[var(--text-primary)]"
          />
          <label className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
            <Switch
              size="1"
              checked={newSourceWatch}
              onCheckedChange={setNewSourceWatch}
              disabled={isReplay}
              aria-label="Watch folder"
            />
            Watch
          </label>
          <button
            type="button"
            onClick={handleAddSource}
            disabled={isReplay || busy || newSourcePath.trim() === ""}
            className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-3 py-1 text-xs text-[var(--text-primary)] disabled:opacity-50"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Add Source
          </button>
        </div>
      </GlassCard>
    </div>
  );
}

export default QueueView;