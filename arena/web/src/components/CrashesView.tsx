// arena/web/src/views/CrashesView.tsx
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { PatchPreviewPanel } from "./PatchPreviewPanel";
import { CrashClustersPanel } from "./CrashClustersPanel";
import { CrashTriageBar } from "./CrashTriageBar";
import { CrashExploitabilityCard, type CrashExploitInput } from "./CrashExploitabilityCard";
import type { ReactNode } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import {
  Check,
  Copy,
  Download,
  FileJson,
  Flag,
  GitBranch,
  Loader2,
  Microscope,
  Play,
  Search,
  ShieldAlert,
  Shrink,
  Terminal,
  X,
} from "lucide-react";

import { ContextStrip, GlassCard, StatusBadge, TooltipHint } from "./primitives";
import { DataTable } from "../components/DataTable";
import {
  bisectCrash,
  crashDownloadUrl,
  fetchCrashAdvisory,
  fetchCrashDetail,
  fetchCrashHex,
  fetchCrashRootCause,
  fetchCrashSarif,
  fetchCrashes,
  minimizeCrash,
  replayCrash,
  reportClientError,
  triageCrash,
} from "../lib/api";
import type { CrashCapabilities } from "../types/protocol";
import { useWorkspace } from "../lib/workspaceContext";

export interface CrashesViewProps {
  isReplay: boolean;
}

interface CrashRecord {
  id: string;
  signature: string;
  target_id: string;
  severity: string;
  triage: string;
  error_kind: string;
  top_frame: string;
  count: number;
  repro_pct: number;
  culprit?: string | null;
  security_impact?: boolean;
  stack?: string[] | string | null;
  hex_bytes?: number[] | string | null;
  bytes?: number[] | string | null;
}

interface ReplayResult {
  reproduced: number;
  runs: number;
  reliability_pct: number;
}

interface MinimizeResult {
  before_bytes: number;
  after_bytes: number;
}

interface BisectResponse {
  status?: string;
  culprit_commit?: string | null;
  summary?: string | null;
}

interface BisectState {
  status: "idle" | "running" | "done" | "error";
  messages: string[];
  culprit: string | null;
}

interface RootCauseResult {
  classification: string;
  remediation: string;
  diff_hint?: string | null;
}

interface AdvisoryResult {
  cvss_score?: number | null;
  cvss_vector?: string | null;
  cwe?: string | null;
  markdown: string;
}

const SEVERITY_FILTERS = [
  { id: "ALL", label: "All" },
  { id: "CRITICAL", label: "Critical" },
  { id: "HIGH", label: "High" },
  { id: "MEDIUM", label: "Medium" },
  { id: "LOW", label: "Low" },
  { id: "FUNCTIONAL", label: "Functional" },
] as const;

type SeverityFilter = (typeof SEVERITY_FILTERS)[number]["id"];

const MAX_HEX_BYTES = 4096;

const SANITIZER_FRAME_RE =
  /(sanitizer|__asan|__ubsan|__msan|__lsan|__tsan|__interceptor|libclang_rt|\blibc\.so|\b__libc|\/ld-|runtime\.go)/i;
const SOURCE_FRAME_RE =
  /([A-Za-z0-9_./-]+\.(?:c|cc|cpp|cxx|h|hh|hpp|py|rs|go|java|m|mm)):(\d{1,7})/;

function normalizeCrashRecord(raw: unknown): CrashRecord {
  const r = (raw ?? {}) as unknown as Record<string, unknown>;
  const culpritRaw = r.culprit ?? r.culprit_commit ?? null;
  const stackRaw = r.stack ?? r.stack_trace ?? null;
  const hexRaw = r.hex_bytes ?? r.payload_hex_preview ?? null;
  const bytesRaw = r.bytes ?? null;
  return {
    id: String(r.id ?? r.crash_id ?? r.signature ?? ""),
    signature: String(r.signature ?? r.id ?? ""),
    target_id: String(r.target_id ?? "unknown"),
    severity: String(r.severity ?? "medium"),
    triage: String(r.triage ?? r.triage_status ?? r.false_crash_risk ?? "untriaged"),
    error_kind: String(r.error_kind ?? "unknown"),
    top_frame: String(r.top_frame ?? "unknown"),
    count: Number(r.count ?? 1),
    repro_pct: Number(r.repro_pct ?? r.reproducibility_pct ?? 0),
    culprit: (culpritRaw ?? null) as string | null,
    security_impact: Boolean(r.security_impact ?? r.is_security_impact ?? false),
    stack: stackRaw as string[] | string | null,
    hex_bytes: hexRaw as number[] | string | null,
    bytes: bytesRaw as number[] | string | null,
  };
}

function toByteArray(raw: number[] | string | null | undefined): number[] {
  if (raw == null) {
    return [];
  }
  if (Array.isArray(raw)) {
    return raw.filter(
      (b): b is number =>
        typeof b === "number" && Number.isFinite(b) && b >= 0 && b <= 255,
    );
  }
  const cleaned = String(raw).replace(/[^0-9a-fA-F]/g, "");
  const out: number[] = [];
  for (let i = 0; i + 1 < cleaned.length; i += 2) {
    out.push(Number.parseInt(cleaned.slice(i, i + 2), 16));
  }
  return out;
}

function normalizeStack(raw: string[] | string | null | undefined): string[] {
  if (raw == null) {
    return [];
  }
  if (Array.isArray(raw)) {
    return raw
      .filter((line): line is string => typeof line === "string")
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
  }
  return String(raw)
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function formatError(err: unknown): string {
  if (err instanceof Error) {
    return err.message;
  }
  if (typeof err === "string") {
    return err;
  }
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}

function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function bisectSocketUrl(crashId: string): string {
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  return `${proto}://${window.location.host}/ws/crashes/${encodeURIComponent(crashId)}/bisect`;
}

interface ToolButtonProps {
  helpKey: string;
  label: string;
  icon: ReactNode;
  onClick: () => void;
  disabled: boolean;
  busy: boolean;
  title?: string;
}

function ToolButton({
  helpKey,
  label,
  icon,
  onClick,
  disabled,
  busy,
  title,
}: ToolButtonProps) {
  return (
    <TooltipHint helpKey={helpKey}>
      <button
        type="button"
        onClick={onClick}
        disabled={disabled || busy}
        title={title}
        className="flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent-primary)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:border-[var(--border-subtle)] disabled:hover:text-[var(--text-secondary)]"
      >
        {busy ? (
          <Loader2 size={13} className="animate-spin" aria-hidden="true" />
        ) : (
          icon
        )}
        <span>{label}</span>
      </button>
    </TooltipHint>
  );
}

interface CopyButtonProps {
  text: string;
  copyKey: string;
  copiedKey: string | null;
  onCopy: (key: string, text: string) => void;
  label: string;
}

function CopyButton({ text, copyKey, copiedKey, onCopy, label }: CopyButtonProps) {
  const isCopied = copiedKey === copyKey;
  return (
    <button
      type="button"
      onClick={() => onCopy(copyKey, text)}
      className="flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--accent-primary)] hover:text-[var(--text-primary)]"
    >
      {isCopied ? (
        <Check size={12} className="text-[var(--status-ok)]" aria-hidden="true" />
      ) : (
        <Copy size={12} aria-hidden="true" />
      )}
      <span>{isCopied ? "Copied" : label}</span>
    </button>
  );
}

interface HexPayloadViewerProps {
  bytes: number[];
}

function HexPayloadViewer({ bytes }: HexPayloadViewerProps) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);

  const rows = useMemo(() => {
    const limited = bytes.slice(0, MAX_HEX_BYTES);
    const out: number[][] = [];
    for (let i = 0; i < limited.length; i += 16) {
      out.push(limited.slice(i, i + 16));
    }
    return out;
  }, [bytes]);

  if (bytes.length === 0) {
    return (
      <p className="text-xs text-[var(--text-muted)]">
        No payload bytes recorded for this crash.
      </p>
    );
  }

  return (
    <div className="overflow-x-auto">
      <div className="inline-block min-w-full font-mono text-[11px] leading-5 tabular-nums">
        {rows.map((row, rowIndex) => {
          const offset = rowIndex * 16;
          return (
            <div key={offset} className="flex items-center gap-4">
              <span className="w-14 shrink-0 text-[var(--text-muted)]">
                {`0x${offset.toString(16).padStart(4, "0")}`}
              </span>
              <div className="flex gap-1">
                {row.map((byte, byteIndex) => {
                  const idx = offset + byteIndex;
                  const active = hoverIndex === idx;
                  return (
                    <span
                      key={idx}
                      onMouseEnter={() => setHoverIndex(idx)}
                      onMouseLeave={() => setHoverIndex(null)}
                      className={`w-5 cursor-default text-center rounded-sm transition-colors ${
                        active
                          ? "bg-[var(--accent-primary-subtle)] text-[var(--accent-primary)]"
                          : "text-[var(--text-primary)]"
                      }`}
                    >
                      {byte.toString(16).padStart(2, "0")}
                    </span>
                  );
                })}
              </div>
              <div className="flex">
                {row.map((byte, byteIndex) => {
                  const idx = offset + byteIndex;
                  const active = hoverIndex === idx;
                  const printable = byte >= 32 && byte <= 126;
                  return (
                    <span
                      key={idx}
                      onMouseEnter={() => setHoverIndex(idx)}
                      onMouseLeave={() => setHoverIndex(null)}
                      className={`w-3 cursor-default text-center rounded-sm transition-colors ${
                        active
                          ? "bg-[var(--accent-primary-subtle)] text-[var(--accent-primary)]"
                          : printable
                            ? "text-[var(--text-secondary)]"
                            : "text-[var(--text-muted)]"
                      }`}
                    >
                      {printable ? String.fromCharCode(byte) : "."}
                    </span>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
      {bytes.length > MAX_HEX_BYTES ? (
        <p className="mt-2 text-[11px] text-[var(--text-muted)]">
          Showing the first {MAX_HEX_BYTES} of {bytes.length} bytes.
        </p>
      ) : null}
    </div>
  );
}

interface StackTraceProps {
  frames: string[];
  targetId: string;
  onJump: (file: string, line: number) => void;
}

function StackTrace({ frames, targetId, onJump }: StackTraceProps) {
  if (frames.length === 0) {
    return (
      <p className="text-xs text-[var(--text-muted)]">
        No symbolized stack frames recorded for this crash.
      </p>
    );
  }

  return (
    <ol className="space-y-0.5 font-mono text-[11px] leading-5 tabular-nums">
      {frames.map((frame, index) => {
        const isSanitizer = SANITIZER_FRAME_RE.test(frame);
        const match = frame.match(SOURCE_FRAME_RE);
        const isTargetSource = !isSanitizer && match !== null;
        return (
          <li
            key={`${index}-${frame}`}
            className={`flex items-start gap-2 ${
              isSanitizer ? "text-[var(--text-muted)]" : "text-[var(--text-primary)]"
            }`}
          >
            <span className="w-8 shrink-0 select-none text-right text-[var(--text-muted)]">
              {index}
            </span>
            {isTargetSource && match ? (
              <button
                type="button"
                title={`Open ${match[1]}:${match[2]} in Coverage for ${targetId}`}
                onClick={() => onJump(match[1], Number.parseInt(match[2], 10))}
                className="break-all text-left text-[var(--accent-primary)] transition-colors hover:underline focus-visible:outline focus-visible:outline-1 focus-visible:outline-[var(--accent-primary)]"
              >
                {frame}
              </button>
            ) : (
              <span className="break-all">{frame}</span>
            )}
          </li>
        );
      })}
    </ol>
  );
}

export function CrashesView({ isReplay }: CrashesViewProps) {
  const {
    selectedTargetId,
    setSelectedTargetId,
    jumpToCoverage,
    openDiagnosticsLogs,
  } = useWorkspace();

  const [crashes, setCrashes] = useState<CrashRecord[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("ALL");
  const [search, setSearch] = useState<string>("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [detail, setDetail] = useState<CrashRecord | null>(null);
  const topExploitInput = useMemo<CrashExploitInput | null>(() => {
    const c = detail ?? crashes[0];
    if (!c) return null;
    const rawSan = String(Reflect.get(c, "sanitizer") ?? "asan").toLowerCase();
    const san = (rawSan === "msan" || rawSan === "tsan" || rawSan === "ubsan" || rawSan === "panic" || rawSan === "unknown") ? rawSan : "asan";
    const kind = String(Reflect.get(c, "error_kind") ?? Reflect.get(c, "signature") ?? "unknown");
    const kindLow = kind.toLowerCase();
    const rawFrames = Reflect.get(c, "stack_frames");
    return {
      crash_id: String(Reflect.get(c, "crash_id") ?? Reflect.get(c, "id") ?? "crash-0"),
      sanitizer: san,
      error_kind: kind,
      is_write: kindLow.includes("write") || kindLow.includes("overflow") || kindLow.includes("uaf"),
      stack_frames: Array.isArray(rawFrames) ? rawFrames.slice(0, 16).map(String) : [],
    };
  }, [detail, crashes]);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [capabilities, setCapabilities] = useState<CrashCapabilities | null>(null);
  const [detailBytes, setDetailBytes] = useState<number[]>([]);

  const [actionError, setActionError] = useState<string | null>(null);
  const [isReplaying, setIsReplaying] = useState<boolean>(false);
  const [replayResult, setReplayResult] = useState<ReplayResult | null>(null);
  const [isMinimizing, setIsMinimizing] = useState<boolean>(false);
  const [minimizeResult, setMinimizeResult] = useState<MinimizeResult | null>(null);
  const [isTriaging, setIsTriaging] = useState<boolean>(false);
  const [triageResult, setTriageResult] = useState<string | null>(null);
  const [isRootCausing, setIsRootCausing] = useState<boolean>(false);
  const [rootCause, setRootCause] = useState<RootCauseResult | null>(null);
  const [isAdvisoryLoading, setIsAdvisoryLoading] = useState<boolean>(false);
  const [advisory, setAdvisory] = useState<AdvisoryResult | null>(null);
  const [bisect, setBisect] = useState<BisectState>({
    status: "idle",
    messages: [],
    culprit: null,
  });
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const detailRequestRef = useRef<number>(0);
  const copyTimerRef = useRef<number | null>(null);

  const isBusy = isReplaying || isMinimizing || isTriaging || isRootCausing;

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const loadCrashes = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const raw = await fetchCrashes();
      const list = Array.isArray(raw) ? raw : [];
      setCrashes(list.map(normalizeCrashRecord));
    } catch (err) {
      const message = formatError(err);
      setLoadError(message);
      try {
        reportClientError("crashes_view_load", message);
      } catch {
        /* ignore reporting failures */
      }
    } finally {
      setLoading(false);
    }
  }, [selectedTargetId]);

  useEffect(() => {
    void loadCrashes();
  }, [loadCrashes]);

  const fetchCrashDetailForSelected = useCallback(
    async (id: string) => {
      const requestToken = detailRequestRef.current + 1;
      detailRequestRef.current = requestToken;

      setDetailLoading(true);
      setDetailError(null);
      setDetail(null);
      setCapabilities(null);
      setDetailBytes([]);
      setReplayResult(null);
      setMinimizeResult(null);
      setTriageResult(null);
      setRootCause(null);
      setAdvisory(null);
      setBisect({ status: "idle", messages: [], culprit: null });
      setActionError(null);

      try {
        const rawDetail = await fetchCrashDetail(id);
        if (detailRequestRef.current !== requestToken) {
          return;
        }
        const normalized = normalizeCrashRecord(rawDetail);
        setDetail(normalized);

        const capsRaw = (rawDetail as { capabilities?: CrashCapabilities | null } | null)
          ?.capabilities;
        setCapabilities(capsRaw ?? null);

        let bytes =
          toByteArray(normalized.bytes) ?? [];
        if (bytes.length === 0) {
          bytes = toByteArray(normalized.hex_bytes);
        }
        if (bytes.length === 0) {
          try {
            const hexResponse = await fetchCrashHex(id);
            if (detailRequestRef.current === requestToken) {
              const hexRows =
                (hexResponse as { hex_rows?: Array<{ bytes?: number[] }> })?.hex_rows ??
                [];
              const assembled: number[] = [];
              for (const row of hexRows) {
                if (Array.isArray(row?.bytes)) {
                  for (const b of row.bytes) {
                    if (typeof b === "number" && b >= 0 && b <= 255) {
                      assembled.push(b);
                    }
                  }
                }
              }
              bytes = assembled;
            }
          } catch (hexErr) {
            // Non-fatal: the hex viewer will just render its empty state.
            try {
              reportClientError("crashes_view_hex", formatError(hexErr));
            } catch {
              /* ignore */
            }
          }
        }
        if (detailRequestRef.current === requestToken) {
          setDetailBytes(bytes);
        }
      } catch (err) {
        if (detailRequestRef.current !== requestToken) {
          return;
        }
        const message = formatError(err);
        setDetailError(message);
        try {
          reportClientError("crashes_view_detail", message);
        } catch {
          /* ignore */
        }
      } finally {
        if (detailRequestRef.current === requestToken) {
          setDetailLoading(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    if (selectedId) {
      void fetchCrashDetailForSelected(selectedId);
    } else {
      detailRequestRef.current += 1;
      setDetail(null);
      setCapabilities(null);
      setDetailBytes([]);
      setDetailError(null);
      setDetailLoading(false);
      setReplayResult(null);
      setMinimizeResult(null);
      setTriageResult(null);
      setRootCause(null);
      setAdvisory(null);
      setBisect({ status: "idle", messages: [], culprit: null });
      setActionError(null);
    }
  }, [selectedId, fetchCrashDetailForSelected]);

  const filteredCrashes = useMemo(() => {
    const term = search.trim().toLowerCase();
    return crashes.filter((crash) => {
      if (severityFilter !== "ALL" && crash.severity.toUpperCase() !== severityFilter) {
        return false;
      }
      if (selectedTargetId && crash.target_id !== selectedTargetId) {
        return false;
      }
      if (term.length > 0) {
        const hay = `${crash.signature} ${crash.id} ${crash.top_frame} ${crash.error_kind} ${crash.target_id}`.toLowerCase();
        if (!hay.includes(term)) {
          return false;
        }
      }
      return true;
    });
  }, [crashes, severityFilter, search, selectedTargetId]);

  const handleCopy = useCallback((key: string, text: string) => {
    try {
      void navigator.clipboard.writeText(text);
      setCopiedKey(key);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => setCopiedKey(null), 1500);
    } catch (err) {
      setActionError(`Copy failed: ${formatError(err)}`);
    }
  }, []);

  const handleReplay = useCallback(async () => {
    if (!selectedId || isBusy) return;
    setIsReplaying(true);
    setActionError(null);
    setReplayResult(null);
    try {
      const raw = await replayCrash(selectedId);
      const r = (raw ?? {}) as unknown as Record<string, unknown>;
      setReplayResult({
        reproduced: Number(r.reproduced ?? 0),
        runs: Number(r.runs ?? r.total ?? 0),
        reliability_pct: Number(
          r.reliability_pct ?? r.reproducibility_pct ?? 0,
        ),
      });
    } catch (err) {
      setActionError(formatError(err));
      try {
        reportClientError("crashes_view_replay", formatError(err));
      } catch {
        /* ignore */
      }
    } finally {
      setIsReplaying(false);
    }
  }, [selectedId, isBusy]);

  const handleMinimize = useCallback(async () => {
    if (!selectedId || isBusy) return;
    setIsMinimizing(true);
    setActionError(null);
    setMinimizeResult(null);
    try {
      const raw = await minimizeCrash(selectedId);
      const r = (raw ?? {}) as unknown as Record<string, unknown>;
      setMinimizeResult({
        before_bytes: Number(r.original_bytes ?? r.before_bytes ?? 0),
        after_bytes: Number(r.minimized_bytes ?? r.after_bytes ?? 0),
      });
    } catch (err) {
      setActionError(formatError(err));
      try {
        reportClientError("crashes_view_minimize", formatError(err));
      } catch {
        /* ignore */
      }
    } finally {
      setIsMinimizing(false);
    }
  }, [selectedId, isBusy]);

  const handleTriage = useCallback(async () => {
    if (!selectedId || isBusy) return;
    setIsTriaging(true);
    setActionError(null);
    setTriageResult(null);
    try {
      const raw = await triageCrash(selectedId);
      const r = (raw ?? {}) as unknown as Record<string, unknown>;
      setTriageResult(String(r.verdict ?? r.triage ?? r.status ?? r.result ?? "triaged"));
    } catch (err) {
      setActionError(formatError(err));
      try {
        reportClientError("crashes_view_triage", formatError(err));
      } catch {
        /* ignore */
      }
    } finally {
      setIsTriaging(false);
    }
  }, [selectedId, isBusy]);

  const handleRootCause = useCallback(async () => {
    if (!selectedId || isBusy) return;
    setIsRootCausing(true);
    setActionError(null);
    setRootCause(null);
    try {
      const raw = await fetchCrashRootCause(selectedId);
      const r = (raw ?? {}) as unknown as Record<string, unknown>;
      setRootCause({
        classification: String(r.category ?? r.classification ?? "unknown"),
        remediation: String(r.explanation ?? r.suggested_guard ?? r.remediation ?? ""),
        diff_hint: ((r.unified_diff_hint ?? r.diff_hint) as string | null | undefined) ?? null,
      });
    } catch (err) {
      setActionError(formatError(err));
      try {
        reportClientError("crashes_view_root_cause", formatError(err));
      } catch {
        /* ignore */
      }
    } finally {
      setIsRootCausing(false);
    }
  }, [selectedId, isBusy]);

  const handleAdvisory = useCallback(async () => {
    if (!selectedId) return;
    setIsAdvisoryLoading(true);
    setActionError(null);
    setAdvisory(null);
    try {
      const raw = await fetchCrashAdvisory(selectedId);
      const r = (raw ?? {}) as unknown as Record<string, unknown>;
      setAdvisory({
        cvss_score: ((r.cvss_estimate ?? r.cvss_score) as number | null | undefined) ?? null,
        cvss_vector: (r.cvss_vector as string | null | undefined) ?? null,
        cwe: ((r.cwe_id ?? r.cwe) as string | null | undefined) ?? null,
        markdown: String(r.advisory_markdown ?? r.markdown ?? r.advisory ?? ""),
      });
    } catch (err) {
      setActionError(formatError(err));
      try {
        reportClientError("crashes_view_advisory", formatError(err));
      } catch {
        /* ignore */
      }
    } finally {
      setIsAdvisoryLoading(false);
    }
  }, [selectedId]);

  const handleBisect = useCallback(async () => {
    if (!selectedId || isBusy) return;
    if (capabilities && capabilities.can_bisect === false) {
      return;
    }
    setActionError(null);
    setBisect({
      status: "running",
      messages: [`Starting git bisect for ${selectedId}...`],
      culprit: null,
    });

    const appendMessage = (msg: string) => {
      setBisect((prev) => ({
        ...prev,
        messages: [...prev.messages, msg],
      }));
    };

    let socket: WebSocket | null = null;
    let settled = false;

    try {
      socket = new WebSocket(bisectSocketUrl(selectedId));
      socket.onopen = () => {
        try {
          socket?.send(JSON.stringify({ crash_id: selectedId }));
        } catch {
          /* ignore */
        }
      };
      socket.onmessage = (event) => {
        let payload: BisectResponse | null = null;
        try {
          payload = JSON.parse(String(event.data)) as BisectResponse;
        } catch {
          appendMessage(String(event.data));
          return;
        }
        if (payload?.summary) {
          appendMessage(payload.summary);
        } else if (payload?.status) {
          appendMessage(payload.status);
        }
        if (payload?.culprit_commit) {
          setBisect((prev) => ({ ...prev, culprit: payload?.culprit_commit ?? null }));
        }
        if (payload?.status === "done" || payload?.status === "complete") {
          settled = true;
          setBisect((prev) => ({ ...prev, status: "done" }));
          socket?.close();
        } else if (payload?.status === "error" || payload?.status === "failed") {
          settled = true;
          const message =
            payload.summary ?? "Git bisect failed";
          setBisect((prev) => ({ ...prev, status: "error" }));
          setActionError(message);
          socket?.close();
        }
      };
      socket.onerror = () => {
        settled = true;
        setBisect((prev) => ({ ...prev, status: "error" }));
        setActionError("Git bisect connection error");
      };
      socket.onclose = () => {
        if (!settled) {
          setBisect((prev) => {
            if (prev.status === "running") {
              return { ...prev, status: "error" };
            }
            return prev;
          });
        }
      };
    } catch (wsErr) {
      try {
        const raw = await bisectCrash(selectedId);
        const r = (raw ?? {}) as unknown as Record<string, unknown>;
        setBisect({
          status: "done",
          messages: [String(r.summary ?? r.culprit_commit_msg ?? "Bisect complete")],
          culprit: (r.culprit_commit as string | null | undefined) ?? null,
        });
      } catch (err) {
        const message = formatError(err);
        setBisect({ status: "error", messages: [message], culprit: null });
        setActionError(message);
        try {
          reportClientError(
            "crashes_view_bisect",
            formatError(wsErr) + " / " + message,
          );
        } catch {
          /* ignore */
        }
      }
    }
  }, [selectedId, isBusy, capabilities]);

  const handleSarifExport = useCallback(async () => {
    if (!selectedId) return;
    setActionError(null);
    try {
      const raw = await fetchCrashSarif(selectedId);
      const json = JSON.stringify(raw, null, 2);
      downloadBlob(
        new Blob([json], { type: "application/json" }),
        `crash-${selectedId}.sarif.json`,
      );
    } catch (err) {
      const message = formatError(err);
      setActionError(message);
      try {
        reportClientError("crashes_view_sarif", message);
      } catch {
        /* ignore */
      }
    }
  }, [selectedId]);

  const handleDownload = useCallback(() => {
    if (!selectedId) return;
    try {
      const url = crashDownloadUrl(selectedId);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `crash-${selectedId}.bin`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
    } catch (err) {
      setActionError(formatError(err));
    }
  }, [selectedId]);

  const columns = useMemo<ColumnDef<CrashRecord, unknown>[]>(
    () => [
      {
        id: "severity",
        header: "Severity",
        accessorKey: "severity",
        cell: ({ row }) => (
          <StatusBadge
            tone={
              row.original.severity.toUpperCase() === "CRITICAL"
                ? "danger"
                : row.original.severity.toUpperCase() === "HIGH"
                  ? "warning"
                  : "neutral"
            }
          >
            {row.original.severity}
          </StatusBadge>
        ),
      },
      {
        id: "signature",
        header: "Signature",
        accessorKey: "signature",
        cell: ({ row }) => (
          <div className="flex flex-col">
            <span className="font-mono text-[11px] text-[var(--text-primary)]">
              {row.original.signature}
            </span>
            <span className="text-[11px] text-[var(--text-muted)]">
              {row.original.top_frame}
            </span>
          </div>
        ),
      },
      {
        id: "target",
        header: "Target",
        accessorKey: "target_id",
      },
      {
        id: "count",
        header: "Count",
        accessorKey: "count",
      },
      {
        id: "repro",
        header: "Repro %",
        accessorKey: "repro_pct",
        cell: ({ row }) => `${row.original.repro_pct}%`,
      },
    ],
    [],
  );

  const stackFrames = useMemo(() => normalizeStack(detail?.stack), [detail]);
  const hexPreview = useMemo(() => {
    if (detailBytes.length > 0) return detailBytes;
    return toByteArray(detail?.hex_bytes);
  }, [detailBytes, detail]);

  const canReplay = capabilities?.can_replay !== false;
  const canMinimize = capabilities?.can_minimize !== false;
  const canBisect = capabilities?.can_bisect !== false;
  const replayReason = capabilities?.replay_unavailable_reason ?? undefined;
  const minimizeReason = capabilities?.minimize_unavailable_reason ?? undefined;
  const bisectReason = capabilities?.bisect_unavailable_reason ?? undefined;

  const unavailableHints: string[] = [];
  if (!canReplay && replayReason) {
    unavailableHints.push(`Replay unavailable: ${replayReason}`);
  }
  if (!canMinimize && minimizeReason) {
    unavailableHints.push(`Minimize unavailable: ${minimizeReason}`);
  }
  if (!canBisect && bisectReason) {
    unavailableHints.push(`Git Bisect unavailable: ${bisectReason}`);
  }

  const handleJumpToCoverage = useCallback(
    (file: string, line: number) => {
      try {
        jumpToCoverage({
          file,
          line,
          target_id: detail?.target_id ?? selectedId ?? "",
        });
      } catch (err) {
        setActionError(formatError(err));
        try {
          reportClientError("crashes_view_jump_coverage", formatError(err));
        } catch {
          /* ignore */
        }
      }
    },
    [jumpToCoverage, detail, selectedId],
  );

  return (
    <div className="flex h-full flex-col gap-3 p-3">
      <ContextStrip>
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1">
            {SEVERITY_FILTERS.map((filter) => (
              <button
                key={filter.id}
                type="button"
                onClick={() => setSeverityFilter(filter.id)}
                className={`rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                  severityFilter === filter.id
                    ? "bg-[var(--accent-primary-subtle)] text-[var(--accent-primary)]"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {filter.label}
              </button>
            ))}
          </div>
          {selectedTargetId ? (
            <div className="flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px]">
              <span className="text-[var(--text-secondary)]">
                Scope: <span className="font-mono">{selectedTargetId}</span>
              </span>
              <button
                type="button"
                onClick={() => setSelectedTargetId(null)}
                className="text-[var(--accent-primary)] hover:underline"
              >
                Back to All Targets
              </button>
            </div>
          ) : null}
          <div className="relative ml-auto">
            <Search
              size={13}
              className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
              aria-hidden="true"
            />
            <input
              type="text"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search crashes…"
              className="w-56 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] py-1 pl-7 pr-2 text-[11px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--accent-primary)] focus:outline-none"
            />
          </div>
        </div>
      </ContextStrip>
        <CrashTriageBar crashes={crashes} activeSeverity={severityFilter === "ALL" || severityFilter === "FUNCTIONAL" ? null : severityFilter.toLowerCase()} onSelectSeverity={(sev) => setSeverityFilter(sev === "critical" ? "CRITICAL" : sev === "high" ? "HIGH" : sev === "medium" ? "MEDIUM" : sev === "low" ? "LOW" : "ALL")} />

        <CrashExploitabilityCard crash={topExploitInput} />
        <details className="arena-glass rounded-[12px] px-3 py-2"><summary className="cursor-pointer text-xs font-medium text-[var(--text-secondary)]">Semantic Crash Clusters</summary><div className="mt-2"><CrashClustersPanel targetId={selectedTargetId} /></div></details>

      {loadError ? (
        <div className="arena-glass rounded-md border border-[var(--status-err)] p-3 text-xs text-[var(--text-primary)]">
          <div className="flex items-start justify-between gap-2">
            <span className="break-all">{loadError}</span>
            <button
              type="button"
              onClick={() => setLoadError(null)}
              className="text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              <X size={14} aria-hidden="true" />
            </button>
          </div>
          <button
            type="button"
            onClick={openDiagnosticsLogs}
            className="mt-2 flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:border-[var(--accent-primary)] hover:text-[var(--text-primary)]"
          >
            <Terminal size={12} aria-hidden="true" />
            <span>Open Diagnostics Logs</span>
          </button>
        </div>
      ) : null}

      <div className="grid flex-1 grid-cols-1 gap-3 lg:grid-cols-[minmax(320px,1fr)_2fr]">
        <GlassCard className="flex min-h-0 flex-col overflow-hidden">
          <div className="flex items-center justify-between px-3 py-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
              Crashes
            </h2>
            <span className="text-[11px] text-[var(--text-muted)]">
              {filteredCrashes.length} shown
            </span>
          </div>
          <div className="min-h-0 flex-1 overflow-auto">
            {loading ? (
              <div className="flex items-center justify-center p-6 text-xs text-[var(--text-muted)]">
                <Loader2 size={16} className="mr-2 animate-spin" aria-hidden="true" />
                Loading crashes…
              </div>
            ) : (
              <DataTable
                data={filteredCrashes}
                columns={columns}
                onRowClick={(row) => setSelectedId(row.id)}
              />
            )}
          </div>
        </GlassCard>

        <GlassCard className="flex min-h-0 flex-col overflow-hidden">
          {!selectedId ? (
            <div className="flex flex-1 items-center justify-center p-8 text-xs text-[var(--text-muted)]">
              Select a crash to inspect its stack trace, payload, and forensic
              actions.
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col">
              <div className="border-b border-[var(--border-subtle)] px-3 py-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Microscope
                      size={14}
                      className="text-[var(--accent-primary)]"
                      aria-hidden="true"
                    />
                    <span className="font-mono text-xs text-[var(--text-primary)]">
                      {detail?.signature ?? selectedId}
                    </span>
                    {detail?.security_impact ? (
                      <StatusBadge tone="danger">
                        <ShieldAlert size={11} className="mr-1" aria-hidden="true" />
                        Security
                      </StatusBadge>
                    ) : null}
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedId(null)}
                    className="text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                    title="Close detail"
                  >
                    <X size={14} aria-hidden="true" />
                  </button>
                </div>

                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  <ToolButton
                    helpKey="crash_replay"
                    label="Replay 5x"
                    icon={<Play size={13} aria-hidden="true" />}
                    onClick={() => void handleReplay()}
                    disabled={isBusy || !canReplay}
                    busy={isReplaying}
                    title={
                      !canReplay
                        ? replayReason ?? "Replay unavailable"
                        : "Replay this crash 5 times"
                    }
                  />
                  <ToolButton
                    helpKey="crash_minimize"
                    label="Minimize Crash"
                    icon={<Shrink size={13} aria-hidden="true" />}
                    onClick={() => void handleMinimize()}
                    disabled={isBusy || !canMinimize}
                    busy={isMinimizing}
                    title={
                      !canMinimize
                        ? minimizeReason ?? "Minimize unavailable"
                        : "Minimize the crashing input"
                    }
                  />
                  <ToolButton
                    helpKey="crash_bisect"
                    label="Git Bisect"
                    icon={<GitBranch size={13} aria-hidden="true" />}
                    onClick={() => void handleBisect()}
                    disabled={isBusy || !canBisect || bisect.status === "running"}
                    busy={bisect.status === "running"}
                    title={
                      !canBisect
                        ? bisectReason ?? "Git bisect unavailable"
                        : "Bisect this crash to find the culprit commit"
                    }
                  />
                  <ToolButton
                    helpKey="crash_triage"
                    label="Triage"
                    icon={<Flag size={13} aria-hidden="true" />}
                    onClick={() => void handleTriage()}
                    disabled={isBusy}
                    busy={isTriaging}
                  />
                  <ToolButton
                    helpKey="crash_root_cause"
                    label="Root Cause"
                    icon={<Microscope size={13} aria-hidden="true" />}
                    onClick={() => void handleRootCause()}
                    disabled={isBusy}
                    busy={isRootCausing}
                  />
                  <ToolButton
                    helpKey="crash_advisory"
                    label="Security Advisory"
                    icon={<ShieldAlert size={13} aria-hidden="true" />}
                    onClick={() => void handleAdvisory()}
                    disabled={isAdvisoryLoading}
                    busy={isAdvisoryLoading}
                  />
                  <ToolButton
                    helpKey="crash_sarif"
                    label="SARIF Export"
                    icon={<FileJson size={13} aria-hidden="true" />}
                    onClick={() => void handleSarifExport()}
                    disabled={isBusy}
                    busy={false}
                  />
                  <ToolButton
                    helpKey="crash_download"
                    label="Download"
                    icon={<Download size={13} aria-hidden="true" />}
                    onClick={handleDownload}
                    disabled={isBusy}
                    busy={false}
                  />
                </div>

                {unavailableHints.length > 0 ? (
                  <p className="mt-1.5 text-[11px] text-[var(--text-muted)]">
                    {unavailableHints.join(" · ")}
                  </p>
                ) : null}
              </div>

              {actionError ? (
                <div className="mx-3 mt-3 arena-glass rounded-md border border-[var(--status-err)] p-3 text-xs text-[var(--text-primary)]">
                  <div className="flex items-start justify-between gap-2">
                    <span className="break-all">{actionError}</span>
                    <button
                      type="button"
                      onClick={() => setActionError(null)}
                      className="shrink-0 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:border-[var(--accent-primary)] hover:text-[var(--text-primary)]"
                    >
                      Dismiss
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={openDiagnosticsLogs}
                    className="mt-2 flex items-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:border-[var(--accent-primary)] hover:text-[var(--text-primary)]"
                  >
                    <Terminal size={12} aria-hidden="true" />
                    <span>Open Diagnostics Logs</span>
                  </button>
                </div>
              ) : null}

              <div className="min-h-0 flex-1 overflow-auto p-3">
                {detailLoading ? (
                  <div className="flex items-center justify-center p-6 text-xs text-[var(--text-muted)]">
                    <Loader2
                      size={16}
                      className="mr-2 animate-spin"
                      aria-hidden="true"
                    />
                    Loading crash detail…
                  </div>
                ) : detailError ? (
                  <div className="rounded-md border border-[var(--status-err)] p-3 text-xs text-[var(--text-primary)]">
                    {detailError}
                  </div>
                ) : (
                  <div className="space-y-4">
                    {replayResult ? (
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2 text-[11px] text-[var(--text-secondary)]">
                        Replay: {replayResult.reproduced}/{replayResult.runs}{" "}
                        reproduced ({replayResult.reliability_pct}% reliability)
                      </div>
                    ) : null}
                    {minimizeResult ? (
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2 text-[11px] text-[var(--text-secondary)]">
                        Minimized: {minimizeResult.before_bytes} →{" "}
                        {minimizeResult.after_bytes} bytes
                      </div>
                    ) : null}
                    {triageResult ? (
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2 text-[11px] text-[var(--text-secondary)]">
                        Triage: {triageResult}
                      </div>
                    ) : null}
                    {rootCause ? (
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2 text-[11px] text-[var(--text-secondary)]">
                        <div className="font-semibold text-[var(--text-primary)]">
                          Root Cause: {rootCause.classification}
                        </div>
                        {rootCause.remediation ? (
                          <p className="mt-1">{rootCause.remediation}</p>
                        ) : null}
                        {rootCause.diff_hint ? (
                          <pre className="mt-1 overflow-auto whitespace-pre-wrap font-mono text-[11px]">
                            {rootCause.diff_hint}
                          </pre>
                        ) : null}
                      </div>
                    ) : null}
                    {advisory ? (
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2 text-[11px] text-[var(--text-secondary)]">
                        <div className="flex items-center gap-2">
                          {advisory.cvss_score != null ? (
                            <StatusBadge tone="danger">
                              CVSS {advisory.cvss_score}
                            </StatusBadge>
                          ) : null}
                          {advisory.cwe ? (
                            <span className="font-mono">{advisory.cwe}</span>
                          ) : null}
                        </div>
                        <pre className="mt-1 overflow-auto whitespace-pre-wrap font-mono text-[11px]">
                          {advisory.markdown}
                        </pre>
                      </div>
                    ) : null}
                    {bisect.status !== "idle" ? (
                      <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2 text-[11px] text-[var(--text-secondary)]">
                        <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                          <GitBranch size={12} aria-hidden="true" />
                          Git Bisect
                          {bisect.status === "running" ? (
                            <Loader2
                              size={12}
                              className="animate-spin"
                              aria-hidden="true"
                            />
                          ) : null}
                        </div>
                        {bisect.messages.length > 0 ? (
                          <ul className="mt-1 space-y-0.5 font-mono">
                            {bisect.messages.map((msg, i) => (
                              <li key={`${i}-${msg}`}>{msg}</li>
                            ))}
                          </ul>
                        ) : null}
                        {bisect.culprit ? (
                          <div className="mt-1">
                            Culprit:{" "}
                            <span className="font-mono text-[var(--text-primary)]">
                              {bisect.culprit}
                            </span>
                          </div>
                        ) : null}
                      </div>
                    ) : null}

                    <section>
                      <div className="mb-1.5 flex items-center justify-between">
                        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                          Stack Trace
                        </h3>
                        {stackFrames.length > 0 ? (
                          <CopyButton
                            text={stackFrames.join("\n")}
                            copyKey="stack"
                            copiedKey={copiedKey}
                            onCopy={handleCopy}
                            label="Copy"
                          />
                        ) : null}
                      </div>
                      <StackTrace
                        frames={stackFrames}
                        targetId={detail?.target_id ?? selectedId ?? ""}
                        onJump={handleJumpToCoverage}
                      />
                    </section>

                    <section>
                      <div className="mb-1.5 flex items-center justify-between">
                        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                          Payload Bytes
                        </h3>
                        {detail?.id ? (
                          <span className="font-mono text-[11px] text-[var(--text-muted)]">
                            {detailBytes.length} bytes
                          </span>
                        ) : null}
                      </div>
                      <HexPayloadViewer bytes={hexPreview} />
                    </section>
                    <PatchPreviewPanel crashId={detail?.id ?? selectedId} targetId={detail?.target_id ?? null} />
                  </div>
                )}
              </div>
            </div>
          )}
        </GlassCard>
      </div>
    </div>
  );
}
