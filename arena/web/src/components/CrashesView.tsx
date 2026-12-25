// arena/web/src/views/CrashesView.tsx
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  X,
} from "lucide-react";

import { ContextStrip, GlassCard, StatusBadge, TooltipHint } from "./primitives";
import { DataTable } from "../components/DataTable";
import {
  bisectCrash,
  crashDownloadUrl,
  fetchCrashAdvisory,
  fetchCrashRootCause,
  fetchCrashSarif,
  fetchCrashes,
  minimizeCrash,
  replayCrash,
  triageCrash,
} from "../lib/api";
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
  const r = (raw ?? {}) as Record<string, unknown>;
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
  return String(err);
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
}

function ToolButton({
  helpKey,
  label,
  icon,
  onClick,
  disabled,
  busy,
}: ToolButtonProps) {
  return (
    <TooltipHint helpKey={helpKey}>
      <button
        type="button"
        onClick={onClick}
        disabled={disabled || busy}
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
  const { selectedTargetId, setSelectedTargetId, jumpToCoverage } = useWorkspace();

  const [crashes, setCrashes] = useState<CrashRecord[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("ALL");
  const [securityOnly, setSecurityOnly] = useState<boolean>(false);
  const [search, setSearch] = useState<string>("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [pendingAction, setPendingAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [replayResult, setReplayResult] = useState<ReplayResult | null>(null);
  const [minimizeResult, setMinimizeResult] = useState<MinimizeResult | null>(null);
  const [bisectState, setBisectState] = useState<BisectState>({
    status: "idle",
    messages: [],
    culprit: null,
  });
  const [rootCause, setRootCause] = useState<RootCauseResult | null>(null);
  const [advisory, setAdvisory] = useState<AdvisoryResult | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const bisectSocketRef = useRef<WebSocket | null>(null);

  const loadCrashes = useCallback(async () => {
    setLoading(true);
    try {
      const rows = (await fetchCrashes()) as unknown;
      const list = Array.isArray(rows) ? rows : [];
      setCrashes(list.map((item) => normalizeCrashRecord(item)));
      setLoadError(null);
    } catch (err) {
      setLoadError(formatError(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCrashes();
  }, [loadCrashes]);

  useEffect(() => {
    return () => {
      bisectSocketRef.current?.close();
      bisectSocketRef.current = null;
    };
  }, []);

  const deduped = useMemo(() => {
    const bySignature = new Map<string, CrashRecord>();
    for (const crash of crashes) {
      const key = crash.signature || crash.id;
      const existing = bySignature.get(key);
      if (!existing || crash.count > existing.count) {
        bySignature.set(key, crash);
      }
    }
    return Array.from(bySignature.values());
  }, [crashes]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return deduped.filter((crash) => {
      if (
        severityFilter !== "ALL" &&
        (crash.severity ?? "unknown").toUpperCase() !== severityFilter
      ) {
        return false;
      }
      if (securityOnly && !crash.security_impact) {
        return false;
      }
      if (selectedTargetId && crash.target_id !== selectedTargetId) {
        return false;
      }
      if (query.length > 0) {
        const haystack = [
          crash.signature,
          crash.error_kind ?? "unknown",
          crash.top_frame ?? "unknown",
          crash.target_id,
          crash.id,
        ]
          .join("\n")
          .toLowerCase();
        if (!haystack.includes(query)) {
          return false;
        }
      }
      return true;
    });
  }, [deduped, severityFilter, securityOnly, selectedTargetId, search]);

  useEffect(() => {
    if (filtered.length === 0) {
      if (selectedId !== null) {
        setSelectedId(null);
      }
      return;
    }
    if (!filtered.some((crash) => crash.id === selectedId)) {
      setSelectedId(filtered[0].id);
    }
  }, [filtered, selectedId]);

  const selected = useMemo(
    () => filtered.find((crash) => crash.id === selectedId) ?? null,
    [filtered, selectedId],
  );

  useEffect(() => {
    setActionError(null);
    setReplayResult(null);
    setMinimizeResult(null);
    setBisectState({ status: "idle", messages: [], culprit: null });
    setRootCause(null);
    setAdvisory(null);
  }, [selectedId]);

  const copyText = useCallback((key: string, text: string) => {
    void navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopiedKey(key);
        window.setTimeout(() => {
          setCopiedKey((current) => (current === key ? null : current));
        }, 1600);
      })
      .catch(() => {
        setCopiedKey(null);
      });
  }, []);

  const runAction = useCallback(
    async (key: string, fn: () => Promise<void>) => {
      if (!selected || pendingAction !== null) {
        return;
      }
      setPendingAction(key);
      setActionError(null);
      try {
        await fn();
      } catch (err) {
        setActionError(formatError(err));
      } finally {
        setPendingAction(null);
      }
    },
    [selected, pendingAction],
  );

  const handleReplay = useCallback(() => {
    if (!selected) {
      return;
    }
    void runAction("replay", async () => {
      const result = (await replayCrash(selected.id, 5)) as unknown as ReplayResult;
      setReplayResult(result);
    });
  }, [selected, runAction]);

  const handleMinimize = useCallback(() => {
    if (!selected) {
      return;
    }
    void runAction("minimize", async () => {
      const result = (await minimizeCrash(selected.id)) as unknown as MinimizeResult;
      setMinimizeResult(result);
      await loadCrashes();
    });
  }, [selected, runAction, loadCrashes]);

  const handleBisect = useCallback(() => {
    if (!selected) {
      return;
    }
    void runAction("bisect", async () => {
      bisectSocketRef.current?.close();
      bisectSocketRef.current = null;
      setBisectState({ status: "running", messages: ["Bisect started"], culprit: null });

      const initial = (await bisectCrash(selected.id)) as unknown as BisectResponse;
      if (
        initial &&
        (initial.status === "done" ||
          initial.status === "complete" ||
          typeof initial.culprit_commit === "string")
      ) {
        setBisectState({
          status: "done",
          culprit: initial.culprit_commit ?? null,
          messages: initial.summary
            ? [initial.summary]
            : ["Bisect finished synchronously"],
        });
        return;
      }

      await new Promise<void>((resolve) => {
        const socket = new WebSocket(bisectSocketUrl(selected.id));
        bisectSocketRef.current = socket;

        socket.onmessage = (event: MessageEvent<string>) => {
          let parsed: {
            type?: string;
            message?: string;
            culprit_commit?: string | null;
          } | null = null;
          try {
            parsed = JSON.parse(event.data) as typeof parsed;
          } catch {
            parsed = { type: "progress", message: event.data };
          }
          if (!parsed) {
            return;
          }
          if (parsed.type === "done" || parsed.type === "complete") {
            setBisectState((prev) => ({
              status: "done",
              culprit: parsed?.culprit_commit ?? prev.culprit,
              messages: parsed?.message
                ? [...prev.messages, parsed.message]
                : prev.messages,
            }));
            socket.close();
            resolve();
            return;
          }
          if (parsed.type === "error") {
            setBisectState((prev) => ({
              status: "error",
              culprit: prev.culprit,
              messages: parsed?.message
                ? [...prev.messages, parsed.message]
                : [...prev.messages, "Bisect failed"],
            }));
            socket.close();
            resolve();
            return;
          }
          if (parsed.message) {
            setBisectState((prev) => ({
              ...prev,
              messages: [...prev.messages, parsed.message as string].slice(-12),
            }));
          }
        };

        socket.onerror = () => {
          setBisectState((prev) => ({
            status: prev.status === "done" ? "done" : "error",
            culprit: prev.culprit,
            messages: [...prev.messages, "Bisect progress stream disconnected"],
          }));
          resolve();
        };

        socket.onclose = () => {
          setBisectState((prev) => {
            if (prev.status === "running") {
              return { ...prev, status: "done" };
            }
            return prev;
          });
          resolve();
        };
      });
    });
  }, [selected, runAction]);

  const handleTriage = useCallback(() => {
    if (!selected) {
      return;
    }
    void runAction("triage", async () => {
      const result = (await triageCrash(selected.id)) as unknown as {
        triage?: string;
      } | null;
      const nextTriage = result?.triage ?? "false_crash";
      setCrashes((prev) =>
        prev.map((crash) =>
          crash.id === selected.id ? { ...crash, triage: nextTriage } : crash,
        ),
      );
    });
  }, [selected, runAction]);

  const handleRootCause = useCallback(() => {
    if (!selected) {
      return;
    }
    void runAction("root-cause", async () => {
      const result = (await fetchCrashRootCause(
        selected.id,
      )) as unknown as RootCauseResult;
      setRootCause(result);
    });
  }, [selected, runAction]);

  const handleAdvisory = useCallback(() => {
    if (!selected) {
      return;
    }
    void runAction("advisory", async () => {
      const result = (await fetchCrashAdvisory(
        selected.id,
      )) as unknown as AdvisoryResult;
      setAdvisory(result);
    });
  }, [selected, runAction]);

  const handleExportSarif = useCallback(() => {
    if (!selected) {
      return;
    }
    void runAction("sarif", async () => {
      const sarif = await fetchCrashSarif(selected.id);
      const blob = new Blob([JSON.stringify(sarif, null, 2)], {
        type: "application/json",
      });
      downloadBlob(blob, `${selected.id}.sarif`);
    });
  }, [selected, runAction]);

  const handleDownloadRaw = useCallback(() => {
    if (!selected) {
      return;
    }
    const anchor = document.createElement("a");
    anchor.href = crashDownloadUrl(selected.id);
    anchor.download = `${selected.id}.bin`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  }, [selected]);

  const handleFrameJump = useCallback(
    (file: string, line: number) => {
      if (!selected) {
        return;
      }
      jumpToCoverage({ targetId: selected.target_id, file, line });
    },
    [selected, jumpToCoverage],
  );

  const columns = useMemo<ColumnDef<CrashRecord, unknown>[]>(
    () => [
      {
        id: "signature",
        accessorKey: "signature",
        header: "Signature",
        cell: ({ row }) => (
          <span
            className="block max-w-[160px] truncate font-mono text-[11px] tabular-nums"
            title={row.original.signature}
          >
            {row.original.signature.slice(0, 12)}
          </span>
        ),
      },
      {
        id: "target",
        accessorKey: "target_id",
        header: "Target",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] tabular-nums">
            {row.original.target_id ?? "unknown"}
          </span>
        ),
      },
      {
        id: "severity",
        accessorKey: "severity",
        header: "Severity",
        cell: ({ row }) => {
          const severity = row.original.severity ?? "unknown";
          const lower = severity.toLowerCase();
          return (
            <StatusBadge tone={lower === "critical" || lower === "high" ? "err" : "warn"}>
              {severity}
            </StatusBadge>
          );
        },
      },
      {
        id: "error_kind",
        accessorKey: "error_kind",
        header: "Error",
        cell: ({ row }) => (
          <span className="max-w-[160px] truncate font-mono text-[11px]">
            {row.original.error_kind ?? "unknown"}
          </span>
        ),
      },
      {
        id: "count",
        accessorKey: "count",
        header: "Count",
        cell: ({ row }) => (
          <span className="font-mono text-[11px] tabular-nums">
            {Number(row.original.count ?? 0)}
          </span>
        ),
      },
    ],
    [],
  );

  const actionsDisabled = isReplay || pendingAction !== null || !selected;
  const selectedBytes = selected
    ? toByteArray(selected.hex_bytes ?? selected.bytes)
    : [];
  const selectedFrames = selected ? normalizeStack(selected.stack) : [];

  return (
    <div className="flex h-full min-h-0 flex-col">
      <ContextStrip tabId="crashes" />

      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {SEVERITY_FILTERS.map((filter) => {
            const active = severityFilter === filter.id;
            return (
              <button
                key={filter.id}
                type="button"
                aria-pressed={active}
                onClick={() => setSeverityFilter(filter.id)}
                className={`rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
                  active
                    ? "border-[var(--accent-primary)] bg-[var(--accent-primary-subtle)] text-[var(--text-primary)]"
                    : "border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {filter.label}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          role="switch"
          aria-checked={securityOnly}
          onClick={() => setSecurityOnly((prev) => !prev)}
          className="flex items-center gap-2 rounded-md px-2 py-1 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text-primary)]"
        >
          <span
            className={`relative inline-flex h-4 w-7 items-center rounded-full border transition-colors ${
              securityOnly
                ? "border-[var(--accent-primary)] bg-[var(--accent-primary)]"
                : "border-[var(--border-subtle)] bg-[var(--bg-elevated)]"
            }`}
          >
            <span
              className={`inline-block h-3 w-3 rounded-full bg-[var(--text-primary)] transition-transform ${
                securityOnly ? "translate-x-3.5" : "translate-x-0.5"
              }`}
            />
          </span>
          <span>Security Impact Only</span>
        </button>

        <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
          <Search
            size={13}
            aria-hidden="true"
            className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
          />
          <input
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search signature, error kind, frame, target, id"
            aria-label="Search crashes"
            className="w-full rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] py-1.5 pl-8 pr-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--accent-primary)] focus:outline-none"
          />
        </div>

        {selectedTargetId ? (
          <span className="flex items-center gap-1.5 rounded-full border border-[var(--accent-primary)] bg-[var(--accent-primary-subtle)] px-2.5 py-1 text-xs text-[var(--text-primary)]">
            <span className="text-[var(--text-muted)]">Target:</span>
            <span className="font-mono text-[11px] tabular-nums">
              {selectedTargetId}
            </span>
            <button
              type="button"
              aria-label="Show all targets"
              title="Show all targets"
              onClick={() => setSelectedTargetId(null)}
              className="flex h-4 w-4 items-center justify-center rounded-full text-[var(--text-secondary)] transition-colors hover:text-[var(--text-primary)]"
            >
              <X size={12} aria-hidden="true" />
            </button>
          </span>
        ) : null}
      </div>

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 overflow-y-auto p-3 lg:grid-cols-12">
        <div className="min-w-0 lg:col-span-6">
          {loadError ? (
            <GlassCard title="Crashes" compact>
              <p className="text-xs text-[var(--status-err)]">
                {`Failed to load crashes: ${loadError}`}
              </p>
            </GlassCard>
          ) : loading ? (
            <GlassCard title="Crashes" compact>
              <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
                <Loader2 size={13} className="animate-spin" aria-hidden="true" />
                <span>Loading crashes</span>
              </div>
            </GlassCard>
          ) : (
            <div className="overflow-x-auto">
              <DataTable<CrashRecord>
                data={filtered}
                columns={columns}
                getRowId={(row) => row.id}
                selectedRowId={selectedId}
                onRowClick={(row) => setSelectedId(row.id)}
                maxHeight="560px"
                emptyTitle="No crashes match these filters"
                emptyDescription="Adjust the severity chips, search text, or target filter to widen the results."
              />
            </div>
          )}
        </div>

        <div className="flex min-w-0 flex-col gap-3 lg:col-span-6">
          <GlassCard
            title="Crash Forensic Inspector"
            compact
            className="min-h-0"
          >
            {!selected ? (
              <p className="text-xs text-[var(--text-muted)]">
                Select a crash in the table to inspect it.
              </p>
            ) : (
              <div className="flex flex-col gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    tone={
                      (selected.severity ?? "unknown").toLowerCase() === "critical" ||
                      (selected.severity ?? "unknown").toLowerCase() === "high"
                        ? "err"
                        : "warn"
                    }
                  >
                    {selected.severity ?? "unknown"}
                  </StatusBadge>
                  <span
                    className="min-w-0 flex-1 truncate font-mono text-xs text-[var(--text-primary)] tabular-nums"
                    title={selected.signature}
                  >
                    {selected.signature || selected.id}
                  </span>
                  <span className="font-mono text-[11px] text-[var(--text-muted)] tabular-nums">
                    {selected.id}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-[var(--text-secondary)] tabular-nums">
                  <span>{`Triage: ${(selected.triage ?? "untriaged").replace(/_/g, " ")}`}</span>
                  <span>{`Error: ${selected.error_kind ?? "unknown"}`}</span>
                  <span>{`Repro: ${Math.round(Number(selected.repro_pct ?? 0))}%`}</span>
                  <span>{`Count: ${Number(selected.count ?? 0)}`}</span>
                </div>

                {isReplay ? (
                  <p className="text-[11px] text-[var(--text-muted)]">
                    Actions are disabled while replay mode is active.
                  </p>
                ) : null}

                <div className="flex flex-wrap items-center gap-1.5">
                  <ToolButton
                    helpKey="replay_5x"
                    label="Replay 5x"
                    icon={<Play size={13} aria-hidden="true" />}
                    onClick={handleReplay}
                    disabled={actionsDisabled}
                    busy={pendingAction === "replay"}
                  />
                  <ToolButton
                    helpKey="minimize_crash"
                    label="Minimize"
                    icon={<Shrink size={13} aria-hidden="true" />}
                    onClick={handleMinimize}
                    disabled={actionsDisabled}
                    busy={pendingAction === "minimize"}
                  />
                  <ToolButton
                    helpKey="git_bisect"
                    label="Git Bisect"
                    icon={<GitBranch size={13} aria-hidden="true" />}
                    onClick={handleBisect}
                    disabled={actionsDisabled}
                    busy={pendingAction === "bisect"}
                  />
                  <ToolButton
                    helpKey="false_crash_risk"
                    label="False Crash Triage"
                    icon={<Flag size={13} aria-hidden="true" />}
                    onClick={handleTriage}
                    disabled={actionsDisabled}
                    busy={pendingAction === "triage"}
                  />
                  <ToolButton
                    helpKey="root_cause"
                    label="Root Cause"
                    icon={<Microscope size={13} aria-hidden="true" />}
                    onClick={handleRootCause}
                    disabled={actionsDisabled}
                    busy={pendingAction === "root-cause"}
                  />
                  <ToolButton
                    helpKey="security_advisory"
                    label="Security Advisory"
                    icon={<ShieldAlert size={13} aria-hidden="true" />}
                    onClick={handleAdvisory}
                    disabled={actionsDisabled}
                    busy={pendingAction === "advisory"}
                  />
                  <ToolButton
                    helpKey="sarif_export"
                    label="Export SARIF"
                    icon={<FileJson size={13} aria-hidden="true" />}
                    onClick={handleExportSarif}
                    disabled={actionsDisabled}
                    busy={pendingAction === "sarif"}
                  />
                  <ToolButton
                    helpKey="download_raw"
                    label="Download Raw"
                    icon={<Download size={13} aria-hidden="true" />}
                    onClick={handleDownloadRaw}
                    disabled={actionsDisabled}
                    busy={false}
                  />
                </div>

                {actionError ? (
                  <p className="text-xs text-[var(--status-err)]">
                    {`Action failed: ${actionError}`}
                  </p>
                ) : null}

                {replayResult ? (
                  <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2">
                    <p className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      Replay result
                    </p>
                    <p className="mt-1 font-mono text-xs text-[var(--text-primary)] tabular-nums">
                      {`${replayResult.reproduced} / ${replayResult.runs} runs reproduced (${replayResult.reliability_pct.toFixed(1)}%)`}
                    </p>
                  </div>
                ) : null}

                {minimizeResult ? (
                  <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2">
                    <p className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      Minimize result
                    </p>
                    <p className="mt-1 font-mono text-xs text-[var(--text-primary)] tabular-nums">
                      {`${minimizeResult.before_bytes} -> ${minimizeResult.after_bytes} bytes`}
                    </p>
                  </div>
                ) : null}

                {bisectState.status !== "idle" ? (
                  <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2">
                    <p className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                      Git bisect
                    </p>
                    <div className="mt-1 space-y-0.5 font-mono text-[11px] leading-4 text-[var(--text-secondary)] tabular-nums">
                      {bisectState.messages.map((message, index) => (
                        <p key={`${index}-${message}`} className="break-all">
                          {message}
                        </p>
                      ))}
                    </div>
                    {bisectState.status === "running" ? (
                      <div className="mt-1 flex items-center gap-2 text-[11px] text-[var(--text-muted)]">
                        <Loader2 size={12} className="animate-spin" aria-hidden="true" />
                        <span>Bisect in progress</span>
                      </div>
                    ) : null}
                    {bisectState.culprit ? (
                      <p className="mt-1 font-mono text-xs text-[var(--accent-primary)] tabular-nums">
                        {`Culprit commit: ${bisectState.culprit}`}
                      </p>
                    ) : null}
                  </div>
                ) : null}

                {rootCause ? (
                  <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                        Root cause
                      </p>
                      {rootCause.diff_hint ? (
                        <CopyButton
                          text={rootCause.diff_hint}
                          copyKey="diff"
                          copiedKey={copiedKey}
                          onCopy={copyText}
                          label="Copy diff"
                        />
                      ) : null}
                    </div>
                    <p className="mt-1 text-xs text-[var(--text-primary)]">
                      {rootCause.classification}
                    </p>
                    <p className="mt-1 text-xs text-[var(--text-secondary)]">
                      {rootCause.remediation}
                    </p>
                    {rootCause.diff_hint ? (
                      <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2 font-mono text-[11px] leading-4 text-[var(--text-secondary)] tabular-nums">
                        {rootCause.diff_hint}
                      </pre>
                    ) : null}
                  </div>
                ) : null}

                {advisory ? (
                  <div className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                        Security advisory
                      </p>
                      <CopyButton
                        text={advisory.markdown}
                        copyKey="advisory"
                        copiedKey={copiedKey}
                        onCopy={copyText}
                        label="Copy Markdown"
                      />
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-[var(--text-secondary)] tabular-nums">
                      {typeof advisory.cvss_score === "number" ? (
                        <span>{`CVSS ${advisory.cvss_score.toFixed(1)}`}</span>
                      ) : null}
                      {advisory.cvss_vector ? (
                        <span className="break-all">{advisory.cvss_vector}</span>
                      ) : null}
                      {advisory.cwe ? <span>{advisory.cwe}</span> : null}
                    </div>
                    <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2 font-mono text-[11px] leading-4 text-[var(--text-secondary)] tabular-nums">
                      {advisory.markdown}
                    </pre>
                  </div>
                ) : null}
              </div>
            )}
          </GlassCard>

          <GlassCard title="Symbolized Stack Trace" compact className="min-h-0">
            <StackTrace
              frames={selectedFrames}
              targetId={selected?.target_id ?? ""}
              onJump={handleFrameJump}
            />
          </GlassCard>

          <GlassCard title="Payload Bytes" compact className="min-h-0">
            <HexPayloadViewer bytes={selectedBytes} />
          </GlassCard>
        </div>
      </div>
    </div>
  );
}

export default CrashesView;
