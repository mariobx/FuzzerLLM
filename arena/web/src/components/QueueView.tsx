import React, {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { ColumnDef } from "@tanstack/react-table";
import {
  Dialog,
  Popover,
  Select,
  Switch,
  Tooltip,
} from "@radix-ui/themes";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  Eye,
  FileText,
  Folder,
  FolderOpen,
  HelpCircle,
  RefreshCw,
  RotateCcw,
  Trash2,
} from "lucide-react";

import { DataTable } from "./DataTable";
import { GLOSSARY, TAB_CONTEXT } from "../lib/glossary";
import type { TabId } from "../lib/glossary";
import { useWorkspace } from "../lib/workspaceContext";
import * as apiModule from "../lib/api";
import { arenaWs } from "../lib/wsClient";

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

export interface FsBrowseEntry {
  name: string;
  path: string;
  isDir: boolean;
  harnessCount?: number;
}

export interface FsBrowseResult {
  path: string;
  parent: string | null;
  entries: FsBrowseEntry[];
}

type AnyFn = (...args: unknown[]) => unknown;

const DEFAULT_POLICY: QueuePolicyConfig = {
  policy: "fair_time_slice",
  timeSliceSecs: 60,
  buildSlots: 4,
};

const POLL_INTERVAL_MS = 5000;
const MAX_BUILD_LOG_CHARS = 12000;
const MIN_BUILD_SLOTS = 1;
const MAX_BUILD_SLOTS = 16;

const STATUS_TONE: Record<
  QueueItemStatus,
  "warn" | "ok" | "info" | "err" | "idle"
> = {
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

const STATUS_COLOR: Record<
  "warn" | "ok" | "info" | "err" | "idle",
  string
> = {
  ok: "var(--status-ok)",
  warn: "var(--status-warn)",
  err: "var(--status-err)",
  info: "var(--status-info)",
  idle: "var(--status-idle)",
};

const POLICY_OPTIONS: Array<{ value: QueuePolicyKind; label: string }> = [
  { value: "fair_time_slice", label: "Fair Time-Slice" },
  { value: "ucb1", label: "UCB1 Adaptive" },
  { value: "manual_pin", label: "Manual Pin" },
];

function joinClasses(
  ...classes: Array<string | false | null | undefined>
): string {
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

async function fetchJsonFallback(
  path: string,
  init?: RequestInit,
): Promise<unknown> {
  const response = await fetch(`${apiBaseUrl()}${path}`, {
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (!response.ok) {
    throw new Error(`Request failed with status ${response.status}`);
  }
  if (response.status === 204) {
    return null;
  }
  return response.json();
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
  if (raw === "queued" || raw === "pending") {
    return "ready";
  }
  if (raw === "error") {
    return "failed";
  }
  if (raw === "done" || raw === "finished") {
    return "completed";
  }
  return "ready";
}

function normalizePolicyKind(value: unknown): QueuePolicyKind {
  const raw = asString(value, "fair_time_slice").toLowerCase();
  if (raw === "fair_time_slice" || raw === "fair") {
    return "fair_time_slice";
  }
  if (raw === "ucb1_adaptive" || raw === "ucb1") {
    return "ucb1";
  }
  if (raw === "manual_pin" || raw === "manual") {
    return "manual_pin";
  }
  return "fair_time_slice";
}

function normalizeSource(raw: unknown, index: number): QueueSource {
  const record = asRecord(raw);
  const path = asString(record.path ?? record.directory ?? record.dir);
  const label = asString(record.label ?? record.name, path || `Folder ${index + 1}`);
  return {
    id: asString(record.id ?? record.source_id, `source-${index}`),
    label,
    path,
    watch: asBoolean(record.watch ?? record.watch_enabled ?? record.live, false),
    harnessCount:
      record.harness_count !== undefined || record.harnessCount !== undefined
        ? asNumber(record.harness_count ?? record.harnessCount, 0)
        : undefined,
    lastScannedAt: asString(
      record.last_scanned_at ?? record.lastScannedAt,
      "",
    ) || null,
  };
}

function normalizeItem(raw: unknown, index: number): QueueItem {
  const record = asRecord(raw);
  const target = asString(record.target ?? record.target_name ?? record.name);
  const batch = asString(record.batch ?? record.batch_id ?? record.group, "default");
  const buildLog = asString(
    record.build_log ?? record.buildLog ?? record.stderr ?? record.error,
    "",
  );
  return {
    id: asString(record.id ?? record.item_id, `item-${index}`),
    status: normalizeStatus(record.status ?? record.state),
    batch,
    target,
    targetId: asString(record.target_id ?? record.targetId, target) || undefined,
    lang: asString(record.lang ?? record.language, "unknown"),
    priority: asNumber(record.priority, 0),
    enabled: asBoolean(record.enabled, true),
    execs: asNumber(record.execs ?? record.total_execs, 0),
    edges: asNumber(record.edges ?? record.coverage_edges, 0),
    crashes: asNumber(record.crashes ?? record.crash_count, 0),
    buildLog: buildLog || undefined,
    buildStderr: asString(record.build_stderr ?? record.buildStderr, "") || undefined,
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

function normalizeFsBrowse(raw: unknown, requestedPath: string): FsBrowseResult {
  const record = asRecord(raw);
  const rawEntries = Array.isArray(record.entries)
    ? record.entries
    : Array.isArray(record.directories)
      ? record.directories
      : Array.isArray(record.children)
        ? record.children
        : [];
  const entries: FsBrowseEntry[] = rawEntries
    .map((entry, index): FsBrowseEntry | null => {
      if (typeof entry === "string") {
        return {
          name: entry.split("/").filter(Boolean).pop() ?? entry,
          path: entry,
          isDir: true,
        };
      }
      const item = asRecord(entry);
      const name = asString(item.name ?? item.basename);
      const path = asString(item.path ?? item.full_path ?? item.dir);
      const isDir = asBoolean(
        item.is_dir ?? item.isDir ?? item.directory,
        true,
      );
      if (!name && !path) {
        return null;
      }
      const harnessCountRaw = item.harness_count ?? item.harnessCount;
      return {
        name: name || path.split("/").filter(Boolean).pop() || `Entry ${index + 1}`,
        path: path || name,
        isDir,
        harnessCount:
          harnessCountRaw !== undefined
            ? asNumber(harnessCountRaw, 0)
            : undefined,
      };
    })
    .filter((entry): entry is FsBrowseEntry => entry !== null);

  const parentRaw = record.parent ?? record.parent_path ?? record.parentPath;
  let parent: string | null =
    typeof parentRaw === "string" && parentRaw.length > 0 ? parentRaw : null;
  if (parent === null && record.has_parent === true) {
    const parts = requestedPath.split("/").filter(Boolean);
    parts.pop();
    parent = parts.length > 0 ? `/${parts.join("/")}` : "/";
  }

  return {
    path: asString(record.path ?? record.current_path, requestedPath),
    parent,
    entries,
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
  const result = await fetchJsonFallback("/api/v1/queue");
  return normalizeQueueState(result);
}

async function browseDirectory(path: string): Promise<FsBrowseResult> {
  const fn = apiFn("browseServerFs");
  if (fn) {
    const result = await Promise.resolve(fn(path));
    return normalizeFsBrowse(result, path);
  }
  const query = path ? `?path=${encodeURIComponent(path)}` : "";
  const result = await fetchJsonFallback(`/api/v1/fs/browse${query}`);
  return normalizeFsBrowse(result, path);
}

async function addSourceRequest(payload: {
  path: string;
  label: string;
  watch: boolean;
}): Promise<void> {
  const fn = apiFn("addQueueSource");
  if (fn) {
    try {
      await Promise.resolve(fn(payload));
      return;
    } catch (firstError) {
      try {
        await Promise.resolve(fn(payload.path, payload.label, payload.watch));
        return;
      } catch {
        throw firstError;
      }
    }
  }
  await fetchJsonFallback("/api/v1/queue/sources", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

async function removeSourceRequest(sourceId: string): Promise<void> {
  const fn = apiFn("removeQueueSource") ?? apiFn("deleteQueueSource");
  if (fn) {
    await Promise.resolve(fn(sourceId));
    return;
  }
  await fetchJsonFallback(`/api/v1/queue/sources/${encodeURIComponent(sourceId)}`, {
    method: "DELETE",
  });
}

async function rescanSourceRequest(sourceId: string): Promise<void> {
  const fn = apiFn("rescanQueueSource") ?? apiFn("rescanSource");
  if (fn) {
    await Promise.resolve(fn(sourceId));
    return;
  }
  await fetchJsonFallback(
    `/api/v1/queue/sources/${encodeURIComponent(sourceId)}/rescan`,
    { method: "POST" },
  );
}

async function updatePolicyRequest(policy: QueuePolicyConfig): Promise<void> {
  const fn = apiFn("updateQueuePolicy");
  const payload = {
    policy: policy.policy,
    time_slice_secs: policy.timeSliceSecs,
    build_slots: policy.buildSlots,
  };
  if (fn) {
    try {
      await Promise.resolve(fn(payload));
      return;
    } catch (firstError) {
      try {
        await Promise.resolve(
          fn(policy.policy, policy.timeSliceSecs, policy.buildSlots),
        );
        return;
      } catch {
        throw firstError;
      }
    }
  }
  await fetchJsonFallback("/api/v1/queue/policy", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

async function patchItemRequest(
  itemId: string,
  patch: Record<string, unknown>,
): Promise<void> {
  const fn = apiFn("patchQueueItem");
  if (fn) {
    await Promise.resolve(fn(itemId, patch));
    return;
  }
  await fetchJsonFallback(`/api/v1/queue/items/${encodeURIComponent(itemId)}`, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
}

async function retryItemRequest(itemId: string): Promise<void> {
  const fn = apiFn("retryQueueItem");
  if (fn) {
    await Promise.resolve(fn(itemId));
    return;
  }
  await fetchJsonFallback(
    `/api/v1/queue/items/${encodeURIComponent(itemId)}/retry`,
    { method: "POST" },
  );
}

function truncateLog(log: string): string {
  if (log.length <= MAX_BUILD_LOG_CHARS) {
    return log;
  }
  return `${log.slice(0, MAX_BUILD_LOG_CHARS)}\n\nLog truncated at ${MAX_BUILD_LOG_CHARS} characters.`;
}

function formatCount(value: number): string {
  return new Intl.NumberFormat("en-US").format(value);
}

function sourceDisplayTitle(source: QueueSource): string {
  const isPathLikeLabel =
    !source.label ||
    source.label === source.path ||
    source.label.startsWith("/");
  if (!isPathLikeLabel) {
    return source.label;
  }
  return source.path.split("/").filter(Boolean).pop() || source.path;
}

function sortDirectoryEntries(entries: FsBrowseEntry[]): FsBrowseEntry[] {
  return entries
    .filter((entry) => entry.isDir)
    .sort((a, b) => {
      const aDot = a.name.startsWith(".") ? 1 : 0;
      const bDot = b.name.startsWith(".") ? 1 : 0;
      if (aDot !== bDot) {
        return aDot - bDot;
      }
      return a.name.localeCompare(b.name);
    });
}

interface ContextStripProps {
  tabId: TabId;
}

function ContextStrip({ tabId }: ContextStripProps): React.ReactElement {
  const { setActiveTab } = useWorkspace();
  const context = TAB_CONTEXT[tabId];
  const connected = Object.values(TAB_CONTEXT).find(
    (candidate) => candidate.id === context.connectsTo,
  );
  const connectedLabel = connected?.label ?? context.connectsTo;

  return (
    <div className="flex min-h-8 items-center gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1">
      <p className="min-w-0 flex-1 truncate text-[11px] leading-4 text-[var(--text-secondary)]">
        {context.purpose}{" "}
        <span className="text-[var(--text-muted)]">
          Connects to {connectedLabel}.
        </span>
      </p>
      <button
        type="button"
        onClick={() => setActiveTab(context.connectsTo as TabId)}
        className="shrink-0 rounded-md border border-[var(--border-subtle)] px-2 py-0.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
      >
        Open {connectedLabel}
      </button>
    </div>
  );
}

interface TooltipHintProps {
  helpKey: string;
}

function TooltipHint({ helpKey }: TooltipHintProps): React.ReactElement | null {
  const entry = GLOSSARY[helpKey];
  if (!entry) {
    return null;
  }

  return (
    <Tooltip
      delayDuration={150}
      content={
        <span className="block max-w-72 text-left">
          <span className="block">
            {entry.term}: {entry.summary}
          </span>
          <span className="mt-1 block text-[11px] leading-4 text-[var(--text-secondary)]">
            {entry.detail}
          </span>
        </span>
      }
    >
      <button
        type="button"
        aria-label={`About ${entry.term}`}
        className="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-sm text-[var(--text-muted)] transition-colors hover:text-[var(--text-secondary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
      >
        <HelpCircle size={13} strokeWidth={1.7} aria-hidden="true" />
      </button>
    </Tooltip>
  );
}

interface GlassCardProps {
  title?: string;
  subtitle?: string;
  helpKey?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

function GlassCard({
  title,
  subtitle,
  helpKey,
  action,
  children,
  className,
}: GlassCardProps): React.ReactElement {
  const hasHeader =
    title !== undefined ||
    subtitle !== undefined ||
    helpKey !== undefined ||
    action !== undefined;

  return (
    <section
      className={joinClasses(
        "arena-surface overflow-hidden rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)]",
        className,
      )}
    >
      {hasHeader ? (
        <div className="flex items-start justify-between gap-3 px-4 pt-4">
          <div className="min-w-0">
            {title !== undefined || helpKey !== undefined ? (
              <div className="flex items-center gap-1.5">
                {title !== undefined ? (
                  <h2 className="truncate text-[13px] font-semibold leading-5 text-[var(--text-primary)]">
                    {title}
                  </h2>
                ) : null}
                {helpKey ? <TooltipHint helpKey={helpKey} /> : null}
              </div>
            ) : null}
            {subtitle !== undefined ? (
              <p className="mt-0.5 text-[11px] leading-4 text-[var(--text-muted)]">
                {subtitle}
              </p>
            ) : null}
          </div>
          {action !== undefined ? (
            <div className="shrink-0">{action}</div>
          ) : null}
        </div>
      ) : null}
      <div className={hasHeader ? "px-4 pb-4 pt-3" : "p-4"}>{children}</div>
    </section>
  );
}

interface StatusBadgeProps {
  status: QueueItemStatus;
}

function StatusBadge({ status }: StatusBadgeProps): React.ReactElement {
  const tone = STATUS_TONE[status];
  const color = STATUS_COLOR[tone];
  return (
    <span
      className="inline-flex items-center whitespace-nowrap rounded-full border px-1.5 py-0.5 font-mono text-[11px] leading-4 tabular-nums"
      style={{
        color,
        borderColor: `color-mix(in srgb, ${color} 30%, transparent)`,
        backgroundColor: `color-mix(in srgb, ${color} 10%, transparent)`,
      }}
    >
      {STATUS_LABEL[status]}
    </span>
  );
}

interface KpiTileProps {
  label: string;
  value: number;
  tone?: "default" | "ok" | "warn" | "err" | "info";
}

function KpiTile({
  label,
  value,
  tone = "default",
}: KpiTileProps): React.ReactElement {
  const color =
    tone === "ok"
      ? "var(--status-ok)"
      : tone === "warn"
        ? "var(--status-warn)"
        : tone === "err"
          ? "var(--status-err)"
          : tone === "info"
            ? "var(--status-info)"
            : "var(--text-primary)";

  return (
    <div className="arena-surface rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3">
      <div className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
        {label}
      </div>
      <div
        className="mt-1 font-mono text-[22px] font-bold leading-7 tabular-nums"
        style={{ color }}
      >
        {formatCount(value)}
      </div>
    </div>
  );
}

function subscribeArenaWs(handler: () => void): () => void {
  const listener = () => {
    handler();
  };

  document.addEventListener("queue_updated", listener);
  window.addEventListener("queue_updated", listener);

  let unsubscribeWs: (() => void) | undefined;
  const wsApi = arenaWs as unknown as {
    onQueueUpdated?: (listenerFn: () => void) => unknown;
  };
  if (typeof wsApi.onQueueUpdated === "function") {
    const result = wsApi.onQueueUpdated(listener);
    if (typeof result === "function") {
      unsubscribeWs = result as () => void;
    }
  }

  return () => {
    document.removeEventListener("queue_updated", listener);
    window.removeEventListener("queue_updated", listener);
    if (unsubscribeWs) {
      try {
        unsubscribeWs();
      } catch {
        return;
      }
    }
  };
}

export const QueueView: React.FC<QueueViewProps> = ({
  isReplay,
  onQueueChanged,
}) => {
  const {
    jumpToCoverage,
    jumpToCrashes,
    jumpToCorpus,
    jumpToSynthesis,
  } = useWorkspace();

  const [sources, setSources] = useState<QueueSource[]>([]);
  const [items, setItems] = useState<QueueItem[]>([]);
  const [policy, setPolicy] = useState<QueuePolicyConfig>(DEFAULT_POLICY);
  const [draftPolicy, setDraftPolicy] = useState<QueuePolicyConfig>(DEFAULT_POLICY);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const [pickerOpen, setPickerOpen] = useState<boolean>(false);
  const [browsePath, setBrowsePath] = useState<string>("");
  const [browseResult, setBrowseResult] = useState<FsBrowseResult | null>(null);
  const [browseLoading, setBrowseLoading] = useState<boolean>(false);
  const [browseError, setBrowseError] = useState<string | null>(null);
  const [sourceLabel, setSourceLabel] = useState<string>("");
  const [sourceWatch, setSourceWatch] = useState<boolean>(true);

  const requestSeq = useRef<number>(0);
  const mountedRef = useRef<boolean>(true);
  const browseSeq = useRef<number>(0);

  const refreshQueue = useCallback(async (showSpinner: boolean) => {
    const seq = requestSeq.current + 1;
    requestSeq.current = seq;
    if (showSpinner) {
      setLoading(true);
    }
    try {
      const state = await loadQueueState();
      if (!mountedRef.current || seq !== requestSeq.current) {
        return;
      }
      setSources(state.sources);
      setItems(state.items);
      setPolicy(state.policy);
      setDraftPolicy(state.policy);
      setError(null);
    } catch (err) {
      if (!mountedRef.current || seq !== requestSeq.current) {
        return;
      }
      setError(err instanceof Error ? err.message : "Could not load queue state.");
    } finally {
      if (mountedRef.current && seq === requestSeq.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void refreshQueue(true);
    return () => {
      mountedRef.current = false;
    };
  }, [refreshQueue]);

  useEffect(() => {
    const unsubscribe = subscribeArenaWs(() => {
      void refreshQueue(false);
    });
    return unsubscribe;
  }, [refreshQueue]);

  useEffect(() => {
    const tick = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        return;
      }
      void refreshQueue(false);
    };
    const timer = window.setInterval(tick, POLL_INTERVAL_MS);
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void refreshQueue(false);
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [refreshQueue]);

  const notifyChanged = useCallback(() => {
    onQueueChanged?.();
  }, [onQueueChanged]);

  const loadBrowse = useCallback(async (path: string) => {
    const seq = browseSeq.current + 1;
    browseSeq.current = seq;
    setBrowseLoading(true);
    setBrowseError(null);
    try {
      const result = await browseDirectory(path);
      if (!mountedRef.current || seq !== browseSeq.current) {
        return;
      }
      setBrowseResult(result);
      setBrowsePath(result.path || path);
    } catch (err) {
      if (!mountedRef.current || seq !== browseSeq.current) {
        return;
      }
      setBrowseError(
        err instanceof Error ? err.message : "Could not browse this directory.",
      );
    } finally {
      if (mountedRef.current && seq === browseSeq.current) {
        setBrowseLoading(false);
      }
    }
  }, []);

  const openPicker = useCallback(() => {
    setPickerOpen(true);
    setSourceLabel("");
    setSourceWatch(true);
    setBrowseError(null);
    void loadBrowse(browsePath);
  }, [browsePath, loadBrowse]);

  const handleAddSource = useCallback(async () => {
    if (isReplay || !browsePath) {
      return;
    }
    setBusyKey("add-source");
    try {
      await addSourceRequest({
        path: browsePath,
        label: sourceLabel.trim(),
        watch: sourceWatch,
      });
      setPickerOpen(false);
      await refreshQueue(false);
      notifyChanged();
    } catch (err) {
      setBrowseError(
        err instanceof Error ? err.message : "Could not add this folder.",
      );
    } finally {
      setBusyKey(null);
    }
  }, [browsePath, isReplay, notifyChanged, refreshQueue, sourceLabel, sourceWatch]);

  const handleRemoveSource = useCallback(
    async (sourceId: string) => {
      if (isReplay) {
        return;
      }
      setBusyKey(`remove-${sourceId}`);
      try {
        await removeSourceRequest(sourceId);
        await refreshQueue(false);
        notifyChanged();
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not remove this folder.");
      } finally {
        setBusyKey(null);
      }
    },
    [isReplay, notifyChanged, refreshQueue],
  );

  const handleRescanSource = useCallback(
    async (sourceId: string) => {
      if (isReplay) {
        return;
      }
      setBusyKey(`rescan-${sourceId}`);
      try {
        await rescanSourceRequest(sourceId);
        await refreshQueue(false);
        notifyChanged();
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not rescan this folder.");
      } finally {
        setBusyKey(null);
      }
    },
    [isReplay, notifyChanged, refreshQueue],
  );

  const handleApplyPolicy = useCallback(async () => {
    if (isReplay) {
      return;
    }
    const clampedSlots = Math.min(
      MAX_BUILD_SLOTS,
      Math.max(MIN_BUILD_SLOTS, Math.round(draftPolicy.buildSlots || 1)),
    );
    const clampedSlice = Math.max(1, Math.round(draftPolicy.timeSliceSecs || 1));
    const nextPolicy: QueuePolicyConfig = {
      policy: draftPolicy.policy,
      timeSliceSecs: clampedSlice,
      buildSlots: clampedSlots,
    };
    setBusyKey("apply-policy");
    try {
      await updatePolicyRequest(nextPolicy);
      setPolicy(nextPolicy);
      setDraftPolicy(nextPolicy);
      await refreshQueue(false);
      notifyChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update the policy.");
    } finally {
      setBusyKey(null);
    }
  }, [draftPolicy, isReplay, notifyChanged, refreshQueue]);

  const handlePriority = useCallback(
    async (item: QueueItem, direction: "up" | "down") => {
      if (isReplay) {
        return;
      }
      const delta = direction === "up" ? 1 : -1;
      const nextPriority = item.priority + delta;
      setBusyKey(`priority-${item.id}`);
      setItems((current) =>
        current.map((candidate) =>
          candidate.id === item.id
            ? { ...candidate, priority: nextPriority }
            : candidate,
        ),
      );
      try {
        await patchItemRequest(item.id, { priority: nextPriority });
        await refreshQueue(false);
        notifyChanged();
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not update priority.");
        await refreshQueue(false);
      } finally {
        setBusyKey(null);
      }
    },
    [isReplay, notifyChanged, refreshQueue],
  );

  const handleToggleEnabled = useCallback(
    async (item: QueueItem, enabled: boolean) => {
      if (isReplay) {
        return;
      }
      setBusyKey(`toggle-${item.id}`);
      setItems((current) =>
        current.map((candidate) =>
          candidate.id === item.id ? { ...candidate, enabled } : candidate,
        ),
      );
      try {
        await patchItemRequest(item.id, { enabled });
        await refreshQueue(false);
        notifyChanged();
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not update this item.");
        await refreshQueue(false);
      } finally {
        setBusyKey(null);
      }
    },
    [isReplay, notifyChanged, refreshQueue],
  );

  const handleRetry = useCallback(
    async (itemId: string) => {
      if (isReplay) {
        return;
      }
      setBusyKey(`retry-${itemId}`);
      try {
        await retryItemRequest(itemId);
        await refreshQueue(false);
        notifyChanged();
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not retry this build.");
      } finally {
        setBusyKey(null);
      }
    },
    [isReplay, notifyChanged, refreshQueue],
  );

  const counts = useMemo(() => {
    let building = 0;
    let ready = 0;
    let running = 0;
    let failed = 0;
    for (const item of items) {
      if (item.status === "building") {
        building += 1;
      } else if (item.status === "ready") {
        ready += 1;
      } else if (item.status === "running") {
        running += 1;
      } else if (item.status === "failed") {
        failed += 1;
      }
    }
    return { building, ready, running, failed };
  }, [items]);

  const sortedDirectories = useMemo(
    () => (browseResult ? sortDirectoryEntries(browseResult.entries) : []),
    [browseResult],
  );

  const columns = useMemo<ColumnDef<QueueItem, unknown>[]>(
    () => [
      {
        id: "status",
        accessorFn: (item) => item.status,
        header: "Status",
        cell: ({ row }) => <StatusBadge status={row.original.status} />,
      },
      {
        id: "batch",
        accessorFn: (item) => item.batch,
        header: "Batch",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {row.original.batch}
          </span>
        ),
      },
      {
        id: "target",
        accessorFn: (item) => item.target,
        header: "Target",
        cell: ({ row }) => (
          <span className="block max-w-64 truncate font-mono text-[11px] tabular-nums text-[var(--text-primary)]">
            {row.original.target}
          </span>
        ),
      },
      {
        id: "lang",
        accessorFn: (item) => item.lang,
        header: "Lang",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {row.original.lang}
          </span>
        ),
      },
      {
        id: "priority",
        accessorFn: (item) => item.priority,
        header: "Priority",
        cell: ({ row }) => {
          const item = row.original;
          const disabled = isReplay || busyKey === `priority-${item.id}`;
          return (
            <div className="flex items-center gap-1">
              <span className="min-w-6 font-mono text-[11px] tabular-nums text-[var(--text-primary)]">
                {item.priority}
              </span>
              <button
                type="button"
                aria-label={`Raise priority for ${item.target}`}
                title="Raise priority"
                disabled={disabled}
                onClick={() => {
                  void handlePriority(item, "up");
                }}
                className="inline-flex h-6 w-6 items-center justify-center rounded-md border border-[var(--border-subtle)] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ArrowUp size={12} strokeWidth={1.8} aria-hidden="true" />
              </button>
              <button
                type="button"
                aria-label={`Lower priority for ${item.target}`}
                title="Lower priority"
                disabled={disabled}
                onClick={() => {
                  void handlePriority(item, "down");
                }}
                className="inline-flex h-6 w-6 items-center justify-center rounded-md border border-[var(--border-subtle)] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ArrowDown size={12} strokeWidth={1.8} aria-hidden="true" />
              </button>
            </div>
          );
        },
      },
      {
        id: "execs",
        accessorFn: (item) => item.execs,
        header: "Execs",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] tabular-nums text-[var(--text-primary)]">
            {formatCount(row.original.execs)}
          </span>
        ),
      },
      {
        id: "edges",
        accessorFn: (item) => item.edges,
        header: "Edges",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] tabular-nums text-[var(--text-primary)]">
            {formatCount(row.original.edges)}
          </span>
        ),
      },
      {
        id: "crashes",
        accessorFn: (item) => item.crashes,
        header: "Crashes",
        cell: ({ row }) => (
          <span
            className="font-mono text-[11px] tabular-nums"
            style={{
              color:
                row.original.crashes > 0
                  ? "var(--status-err)"
                  : "var(--text-primary)",
            }}
          >
            {formatCount(row.original.crashes)}
          </span>
        ),
      },
      {
        id: "actions",
        header: "Actions",
        enableSorting: false,
        cell: ({ row }) => {
          const item = row.original;
          const targetId = item.targetId ?? item.target;
          const toggleDisabled = isReplay || busyKey === `toggle-${item.id}`;
          const retryDisabled = isReplay || busyKey === `retry-${item.id}`;
          const logText = truncateLog(
            item.buildLog ?? item.buildStderr ?? item.error ?? "No build log recorded.",
          );

          return (
            <div className="flex flex-wrap items-center gap-1.5">
              <Switch
                size="1"
                checked={item.enabled}
                disabled={toggleDisabled}
                aria-label={`Enable ${item.target}`}
                onCheckedChange={(checked) => {
                  void handleToggleEnabled(item, checked);
                }}
              />

              {item.status === "failed" ? (
                <>
                  <Popover.Root>
                    <Popover.Trigger>
                      <button
                        type="button"
                        className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]"
                      >
                        <FileText size={12} strokeWidth={1.8} aria-hidden="true" />
                        View Build Log
                      </button>
                    </Popover.Trigger>
                    <Popover.Content
                      side="left"
                      align="start"
                      className="max-w-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3"
                    >
                      <div className="mb-2 flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
                        <AlertTriangle
                          size={13}
                          strokeWidth={1.8}
                          aria-hidden="true"
                          style={{ color: "var(--status-err)" }}
                        />
                        Build log for {item.target}
                      </div>
                      <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2 font-mono text-[11px] leading-4 tabular-nums text-[var(--text-secondary)]">
                        {logText}
                      </pre>
                    </Popover.Content>
                  </Popover.Root>
                  <button
                    type="button"
                    disabled={retryDisabled}
                    onClick={() => {
                      void handleRetry(item.id);
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <RotateCcw size={12} strokeWidth={1.8} aria-hidden="true" />
                    Retry Build
                  </button>
                </>
              ) : null}

              {item.status === "ready" || item.status === "running" ? (
                <>
                  <button
                    type="button"
                    onClick={() =>
                      jumpToCoverage({ targetId, file: item.target })
                    }
                    className="rounded-md border border-[var(--border-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  >
                    Coverage
                  </button>
                  <button
                    type="button"
                    onClick={() => jumpToCrashes(targetId)}
                    className="rounded-md border border-[var(--border-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  >
                    Crashes
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      jumpToCorpus({ targetId, highlightFilenames: [] })
                    }
                    className="rounded-md border border-[var(--border-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  >
                    Corpus
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      jumpToSynthesis({ targetId, file: item.target })
                    }
                    className="rounded-md border border-[var(--border-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  >
                    Seed Synthesis
                  </button>
                </>
              ) : null}
            </div>
          );
        },
      },
    ],
    [
      busyKey,
      handlePriority,
      handleRetry,
      handleToggleEnabled,
      isReplay,
      jumpToCorpus,
      jumpToCoverage,
      jumpToCrashes,
      jumpToSynthesis,
    ],
  );

  const policySelectValue =
    draftPolicy.policy === "ucb1_adaptive" ? "ucb1" : draftPolicy.policy;

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <ContextStrip tabId="queue" />

      <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto p-3">
        {isReplay ? (
          <div className="flex items-center gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-[11px] text-[var(--text-secondary)]">
            <Eye size={13} strokeWidth={1.8} aria-hidden="true" />
            Replay mode is active. Queue changes are disabled while you inspect saved state.
          </div>
        ) : null}

        <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <KpiTile label="Watched Folders" value={sources.length} />
          <KpiTile label="Building" value={counts.building} tone="warn" />
          <KpiTile label="Ready" value={counts.ready} tone="ok" />
          <KpiTile label="Running" value={counts.running} tone="info" />
          <KpiTile label="Failed" value={counts.failed} tone="err" />
        </div>

        {error ? (
          <div
            role="alert"
            className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-[11px]"
            style={{ color: "var(--status-err)" }}
          >
            <span>{error}</span>
            <button
              type="button"
              onClick={() => {
                void refreshQueue(true);
              }}
              className="rounded-md border border-[var(--border-subtle)] px-2 py-0.5 text-[11px] text-[var(--text-secondary)] transition-colors hover:text-[var(--text-primary)]"
            >
              Retry
            </button>
          </div>
        ) : null}

        <GlassCard
          title="Watched Folders and Scheduling Policy"
          subtitle="Point Arena at existing fuzzerllm output folders or watch incoming scripts."
        >
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="min-w-0">
              <div className="mb-2 flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                  Watched Folders
                </span>
                <button
                  type="button"
                  disabled={isReplay}
                  onClick={openPicker}
                  className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-[11px] font-medium text-[var(--text-primary)] transition-colors disabled:cursor-not-allowed disabled:opacity-40"
                  style={{
                    backgroundColor: "var(--accent-primary)",
                  }}
                >
                  + Add Folder / Watch
                </button>
              </div>

              {sources.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[var(--border-subtle)] p-3 text-[11px] text-[var(--text-muted)]">
                  No folders are watched yet. Add a folder to build and schedule its harnesses.
                </div>
              ) : (
                <ul className="flex flex-col gap-2">
                  {sources.map((source) => {
                    const title = sourceDisplayTitle(source);
                    return (
                      <li
                        key={source.id}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-2"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <Folder
                              size={13}
                              strokeWidth={1.8}
                              aria-hidden="true"
                              className="shrink-0 text-[var(--text-muted)]"
                            />
                            <span className="truncate text-[12px] font-medium text-[var(--text-primary)]">
                              {title}
                            </span>
                            {source.watch ? (
                              <span
                                className="inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5 font-mono text-[10px] leading-3 tabular-nums"
                                style={{
                                  color: "var(--status-ok)",
                                  borderColor:
                                    "color-mix(in srgb, var(--status-ok) 30%, transparent)",
                                }}
                              >
                                Live
                              </span>
                            ) : null}
                            {source.harnessCount !== undefined ? (
                              <span className="font-mono text-[10px] tabular-nums text-[var(--text-muted)]">
                                {formatCount(source.harnessCount)} harnesses
                              </span>
                            ) : null}
                          </div>
                          <div
                            className="mt-0.5 truncate font-mono text-[11px] tabular-nums text-[var(--text-muted)]"
                            title={source.path}
                          >
                            {source.path}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          <button
                            type="button"
                            aria-label={`Rescan ${source.label}`}
                            title="Rescan"
                            disabled={isReplay || busyKey === `rescan-${source.id}`}
                            onClick={() => {
                              void handleRescanSource(source.id);
                            }}
                            className="inline-flex h-6 w-6 items-center justify-center rounded-md border border-[var(--border-subtle)] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            <RefreshCw size={12} strokeWidth={1.8} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            aria-label={`Remove ${source.label}`}
                            title="Remove"
                            disabled={isReplay || busyKey === `remove-${source.id}`}
                            onClick={() => {
                              void handleRemoveSource(source.id);
                            }}
                            className="inline-flex h-6 w-6 items-center justify-center rounded-md border border-[var(--border-subtle)] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            <Trash2 size={12} strokeWidth={1.8} aria-hidden="true" />
                          </button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="min-w-0 border-t border-[var(--border-subtle)] pt-3 lg:border-l lg:border-t-0 lg:pl-4 lg:pt-0">
              <div className="mb-2 text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                Core Scheduling Policy
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <div className="mb-1 flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
                    <span>Policy</span>
                    <TooltipHint helpKey="policy_fair" />
                  </div>
                  <Select.Root
                    value={policySelectValue}
                    disabled={isReplay}
                    onValueChange={(value) => {
                      setDraftPolicy((current) => ({
                        ...current,
                        policy: normalizePolicyKind(value),
                      }));
                    }}
                  >
                    <Select.Trigger className="w-full" />
                    <Select.Content>
                      {POLICY_OPTIONS.map((option) => (
                        <Select.Item key={option.value} value={option.value}>
                          {option.label}
                        </Select.Item>
                      ))}
                    </Select.Content>
                  </Select.Root>
                </div>

                {draftPolicy.policy === "fair_time_slice" ? (
                  <div>
                    <label
                      htmlFor="queue-time-slice"
                      className="mb-1 block text-[11px] text-[var(--text-secondary)]"
                    >
                      Time Slice (seconds)
                    </label>
                    <input
                      id="queue-time-slice"
                      type="number"
                      min={1}
                      step={1}
                      disabled={isReplay}
                      value={draftPolicy.timeSliceSecs}
                      onChange={(event) => {
                        const next = Number(event.target.value);
                        setDraftPolicy((current) => ({
                          ...current,
                          timeSliceSecs: Number.isFinite(next) ? next : 1,
                        }));
                      }}
                      className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 font-mono text-[12px] tabular-nums text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)] disabled:cursor-not-allowed disabled:opacity-40"
                    />
                  </div>
                ) : null}

                <div>
                  <div className="mb-1 flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
                    <label htmlFor="queue-build-slots">Build Slots</label>
                    <TooltipHint helpKey="build_pool" />
                  </div>
                  <input
                    id="queue-build-slots"
                    type="number"
                    min={MIN_BUILD_SLOTS}
                    max={MAX_BUILD_SLOTS}
                    step={1}
                    disabled={isReplay}
                    value={draftPolicy.buildSlots}
                    onChange={(event) => {
                      const next = Number(event.target.value);
                      setDraftPolicy((current) => ({
                        ...current,
                        buildSlots: Number.isFinite(next)
                          ? Math.min(
                              MAX_BUILD_SLOTS,
                              Math.max(MIN_BUILD_SLOTS, Math.round(next)),
                            )
                          : MIN_BUILD_SLOTS,
                      }));
                    }}
                    className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 font-mono text-[12px] tabular-nums text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)] disabled:cursor-not-allowed disabled:opacity-40"
                  />
                </div>
              </div>

              <div className="mt-3 flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] tabular-nums text-[var(--text-muted)]">
                  Active: {policy.policy === "fair_time_slice"
                    ? "Fair Time-Slice"
                    : policy.policy === "manual_pin"
                      ? "Manual Pin"
                      : "UCB1 Adaptive"}
                </span>
                <button
                  type="button"
                  disabled={isReplay || busyKey === "apply-policy"}
                  onClick={() => {
                    void handleApplyPolicy();
                  }}
                  className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)] transition-colors hover:border-[var(--text-muted)] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Apply Policy
                </button>
              </div>
            </div>
          </div>
        </GlassCard>

        <GlassCard
          title="Queue Items"
          subtitle="Build and run status for every harness in the watched folders."
          action={
            <button
              type="button"
              onClick={() => {
                void refreshQueue(true);
              }}
              className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 py-1 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              <RefreshCw size={12} strokeWidth={1.8} aria-hidden="true" />
              Refresh
            </button>
          }
        >
          <DataTable<QueueItem>
            data={items}
            columns={columns}
            getRowId={(row) => row.id}
            emptyTitle={loading ? "Loading queue" : "No queue items"}
            emptyDescription={
              loading
                ? "Fetching the current build queue."
                : "Add a watched folder to discover harnesses and start building."
            }
            maxHeight="520px"
          />
        </GlassCard>
      </div>

      <Dialog.Root open={pickerOpen} onOpenChange={setPickerOpen}>
        <Dialog.Content className="max-w-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)]">
          <Dialog.Title className="text-[14px] font-semibold text-[var(--text-primary)]">
            Add Folder or Watch Directory
          </Dialog.Title>
          <Dialog.Description className="mt-1 text-[11px] leading-4 text-[var(--text-muted)]">
            Browse server directories to pick a fuzzerllm output folder. You do not need to type long paths.
          </Dialog.Description>

          <div className="mt-3 flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!browseResult?.parent || browseLoading}
                onClick={() => {
                  if (browseResult?.parent) {
                    void loadBrowse(browseResult.parent);
                  }
                }}
                className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[var(--border-subtle)] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-40"
                aria-label="Go to parent directory"
                title="Parent directory"
              >
                <ChevronLeft size={14} strokeWidth={1.8} aria-hidden="true" />
              </button>
              <div className="flex min-w-0 flex-1 items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1">
                <FolderOpen
                  size={13}
                  strokeWidth={1.8}
                  aria-hidden="true"
                  className="shrink-0 text-[var(--text-muted)]"
                />
                <span
                  className="truncate font-mono text-[11px] tabular-nums text-[var(--text-primary)]"
                  title={browsePath}
                >
                  {browsePath || "/"}
                </span>
              </div>
            </div>

            {browseError ? (
              <div
                role="alert"
                className="rounded-md border border-[var(--border-subtle)] px-2 py-1.5 text-[11px]"
                style={{ color: "var(--status-err)" }}
              >
                {browseError}
              </div>
            ) : null}

            <div className="max-h-56 overflow-auto rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] pb-2">
              {browseLoading ? (
                <div className="p-3 text-[11px] text-[var(--text-muted)]">
                  Loading directories.
                </div>
              ) : sortedDirectories.length > 0 ? (
                <ul className="divide-y divide-[var(--border-subtle)]">
                  {sortedDirectories.map((entry) => (
                    <li key={entry.path}>
                      <button
                        type="button"
                        onClick={() => {
                          void loadBrowse(entry.path);
                        }}
                        className="flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left transition-colors hover:bg-[var(--bg-active)]"
                      >
                        <span className="flex min-w-0 items-center gap-1.5">
                          <Folder
                            size={13}
                            strokeWidth={1.8}
                            aria-hidden="true"
                            className="shrink-0 text-[var(--text-muted)]"
                          />
                          <span className="truncate font-mono text-[11px] tabular-nums text-[var(--text-primary)]">
                            {entry.name}
                          </span>
                        </span>
                        {entry.harnessCount !== undefined ? (
                          <span className="shrink-0 rounded-full border border-[var(--border-subtle)] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[var(--text-secondary)]">
                            {formatCount(entry.harnessCount)} harnesses
                          </span>
                        ) : null}
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="p-3 text-[11px] text-[var(--text-muted)]">
                  No subdirectories found here.
                </div>
              )}
            </div>

            <div>
              <label
                htmlFor="queue-source-label"
                className="mb-1 block text-[11px] text-[var(--text-secondary)]"
              >
                Label
              </label>
              <input
                id="queue-source-label"
                type="text"
                value={sourceLabel}
                onChange={(event) => setSourceLabel(event.target.value)}
                placeholder="Optional display name"
                className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-[12px] text-[var(--text-primary)] focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
              />
            </div>

            <div className="flex items-center justify-between gap-2 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-2">
              <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-primary)]">
                <span>Watch directory for new scripts</span>
                <TooltipHint helpKey="queue_watch" />
              </div>
              <Switch
                size="1"
                checked={sourceWatch}
                onCheckedChange={setSourceWatch}
                aria-label="Watch directory for new scripts"
              />
            </div>

            <div className="flex items-center justify-end gap-2">
              <Dialog.Close>
                <button
                  type="button"
                  className="rounded-md border border-[var(--border-subtle)] px-2.5 py-1 text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  Cancel
                </button>
              </Dialog.Close>
              <button
                type="button"
                disabled={isReplay || !browsePath || busyKey === "add-source"}
                onClick={() => {
                  void handleAddSource();
                }}
                className="rounded-md px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)] transition-colors disabled:cursor-not-allowed disabled:opacity-40"
                style={{ backgroundColor: "var(--accent-primary)" }}
              >
                Add to Queue
              </button>
            </div>
          </div>
        </Dialog.Content>
      </Dialog.Root>
    </div>
  );
};

export default QueueView;
