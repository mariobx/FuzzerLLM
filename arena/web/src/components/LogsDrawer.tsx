import { useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronUp,
  Copy,
  Eraser,
  Pause,
  Play,
  RefreshCw,
  Search,
  Terminal,
  X,
} from "lucide-react";
import AnsiLine from "./AnsiLine";
import { arenaWs } from "../lib/wsClient";
import { fetchDiagnostics } from "../lib/api";
import type { LogLine } from "../types/protocol";
import type { DiagnosticEvent } from "../types/protocol";
import { useWorkspace } from "../lib/workspaceContext";

export interface LogsDrawerProps {
  open: boolean;
  onToggle: () => void;
  initialWorkerFilter?: string;
}

const MAX_BUFFER_LINES = 1500;
const DIAGNOSTIC_POLL_MS = 3000;
const DIAGNOSTIC_LIMIT = 200;

type LevelFilter = "all" | "errors" | "coverage";

const LEVEL_OPTIONS: Array<{ value: LevelFilter; label: string }> = [
  { value: "all", label: "All" },
  { value: "errors", label: "Errors / ASan" },
  { value: "coverage", label: "Coverage" },
];

const ERROR_PATTERN =
  /(error|fatal|failed|asan|ubsan|msan|tsan|sanitizer|segv|sigsegv|sigabrt|sigill|abort|assert|crash|panic|exception|leak|heap-buffer-overflow|stack-buffer|use-after-free|double-free|out-of-memory|oom)/i;

const COVERAGE_PATTERN =
  /(coverage|cov[_\s-]?edges?|instrumented|llvm-cov|guard|bitmap)/i;

type DiagnosticSeverity = "all" | "error" | "warn" | "info";

const SEVERITY_OPTIONS: Array<{ value: DiagnosticSeverity; label: string }> = [
  { value: "all", label: "All" },
  { value: "error", label: "Error" },
  { value: "warn", label: "Warn" },
  { value: "info", label: "Info" },
];

const DIAGNOSTIC_SEVERITY_PATTERN: Record<string, RegExp> = {
  error: /\b(error|err|fatal|critical|crit)\b/i,
  warn: /\b(warn|warning)\b/i,
  info: /\b(info|informational)\b/i,
};

function formatTimestamp(tsMs: number): string {
  const d = new Date(tsMs);
  const pad = (n: number, width = 2) => String(n).padStart(width, "0");
  const hh = pad(d.getHours());
  const mm = pad(d.getMinutes());
  const ss = pad(d.getSeconds());
  const mmm = pad(d.getMilliseconds(), 3);
  return `${hh}:${mm}:${ss}.${mmm}`;
}

function formatDiagTimestamp(ts?: string | number): string {
  const ms =
    typeof ts === "number"
      ? ts
      : typeof ts === "string"
        ? Date.parse(ts)
        : Date.now();
  if (Number.isNaN(ms)) {
    return "";
  }
  return formatTimestamp(ms);
}

export function LogsDrawer({ open, onToggle, initialWorkerFilter }: LogsDrawerProps) {
  const { logsTab, setLogsTab } = useWorkspace();
  const [lines, setLines] = useState<LogLine[]>([]);
  const [workerFilter, setWorkerFilter] = useState<string>("all");
  const [levelFilter, setLevelFilter] = useState<LevelFilter>("all");
  const [query, setQuery] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);
  const [paused, setPaused] = useState(false);

  const [diagnostics, setDiagnostics] = useState<DiagnosticEvent[]>([]);
  const [diagSeverity, setDiagSeverity] = useState<DiagnosticSeverity>("all");
  const [diagQuery, setDiagQuery] = useState("");
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagPaused, setDiagPaused] = useState(false);
  const [diagAutoScroll, setDiagAutoScroll] = useState(true);
  const [diagError, setDiagError] = useState<string | null>(null);

  const pausedRef = useRef(paused);
  const diagPausedRef = useRef(diagPaused);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const diagScrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    diagPausedRef.current = diagPaused;
  }, [diagPaused]);

  useEffect(() => {
    setWorkerFilter(
      initialWorkerFilter && initialWorkerFilter.length > 0 ? initialWorkerFilter : "all",
    );
  }, [initialWorkerFilter]);

  useEffect(() => {
    const handler = (incoming: LogLine[]) => {
      if (pausedRef.current || !incoming || incoming.length === 0) {
        return;
      }
      setLines((prev) => {
        const next = prev.concat(incoming);
        return next.length > MAX_BUFFER_LINES
          ? next.slice(next.length - MAX_BUFFER_LINES)
          : next;
      });
    };
    const unsub = arenaWs.onLogs(handler);
    return () => {
      if (typeof unsub === "function") {
        unsub();
      }
    };
  }, []);

  useEffect(() => {
    const el = scrollRef.current;
    if (el && autoScroll) {
      el.scrollTop = el.scrollHeight;
    }
  }, [lines, autoScroll, open]);

  const loadDiagnostics = async (showSpinner: boolean) => {
    if (showSpinner) {
      setDiagLoading(true);
    }
    try {
      const res = await fetchDiagnostics(DIAGNOSTIC_LIMIT);
      const incoming = Array.isArray(res) ? res : Array.isArray(res?.events) ? res.events : [];
      setDiagError(null);
      if (diagPausedRef.current) {
        return;
      }
      setDiagnostics(incoming.slice(0, MAX_BUFFER_LINES));
    } catch (err) {
      setDiagError(err instanceof Error ? err.message : String(err));
    } finally {
      if (showSpinner) {
        setDiagLoading(false);
      }
    }
  };

  useEffect(() => {
    if (!open || logsTab !== "diagnostics") {
      return;
    }
    let cancelled = false;
    void (async () => {
      if (!cancelled) {
        await loadDiagnostics(true);
      }
    })();
    const interval = window.setInterval(() => {
      if (!cancelled && !diagPausedRef.current) {
        void loadDiagnostics(false);
      }
    }, DIAGNOSTIC_POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [open, logsTab]);

  useEffect(() => {
    const el = diagScrollRef.current;
    if (el && diagAutoScroll) {
      el.scrollTop = el.scrollHeight;
    }
  }, [diagnostics, diagAutoScroll, open, logsTab]);

  const workerIds = useMemo(() => {
    const seen = new Set<string>();
    const ordered: string[] = [];
    for (const line of lines) {
      if (line.worker_id && !seen.has(line.worker_id)) {
        seen.add(line.worker_id);
        ordered.push(line.worker_id);
      }
    }
    return ordered;
  }, [lines]);

  const errorCount = useMemo(
    () => lines.reduce((n, line) => (ERROR_PATTERN.test(line.text) ? n + 1 : n), 0),
    [lines],
  );

  const diagnosticsErrorCount = useMemo(() => {
    return diagnostics.reduce((n, event) => {
      const sev = String((event.level ?? event.severity) ?? "").toLowerCase();
      if (sev === "error" || sev === "fatal" || sev === "critical") {
        return n + 1;
      }
      const text = `${event.message ?? ""} ${event.detail ?? ""}`;
      return DIAGNOSTIC_SEVERITY_PATTERN.error.test(text) ? n + 1 : n;
    }, 0);
  }, [diagnostics]);

  const searchPattern = useMemo(() => {
    const q = query.trim();
    if (!q) {
      return null;
    }
    try {
      return new RegExp(q, "i");
    } catch {
      return null;
    }
  }, [query]);

  const invalidRegex = query.trim().length > 0 && searchPattern === null;

  const visibleLines = useMemo(() => {
    const q = query.trim().toLowerCase();
    return lines.filter((line) => {
      if (workerFilter !== "all" && line.worker_id !== workerFilter) {
        return false;
      }
      if (levelFilter === "errors" && !ERROR_PATTERN.test(line.text)) {
        return false;
      }
      if (levelFilter === "coverage" && !COVERAGE_PATTERN.test(line.text)) {
        return false;
      }
      if (q) {
        if (searchPattern) {
          if (!searchPattern.test(line.text)) {
            return false;
          }
        } else if (!line.text.toLowerCase().includes(q)) {
          return false;
        }
      }
      return true;
    });
  }, [lines, workerFilter, levelFilter, query, searchPattern]);

  const diagSearchPattern = useMemo(() => {
    const q = diagQuery.trim();
    if (!q) {
      return null;
    }
    try {
      return new RegExp(q, "i");
    } catch {
      return null;
    }
  }, [diagQuery]);

  const diagInvalidRegex = diagQuery.trim().length > 0 && diagSearchPattern === null;

  const visibleDiagnostics = useMemo(() => {
    const q = diagQuery.trim().toLowerCase();
    return diagnostics.filter((event) => {
      const sev = String((event.level ?? event.severity) ?? "").toLowerCase();
      if (diagSeverity === "error") {
        const isErr =
          sev === "error" ||
          sev === "fatal" ||
          sev === "critical" ||
          DIAGNOSTIC_SEVERITY_PATTERN.error.test(
            `${event.message ?? ""} ${event.detail ?? ""}`,
          );
        if (!isErr) {
          return false;
        }
      } else if (diagSeverity === "warn") {
        const isWarn =
          sev === "warn" ||
          sev === "warning" ||
          DIAGNOSTIC_SEVERITY_PATTERN.warn.test(
            `${event.message ?? ""} ${event.detail ?? ""}`,
          );
        if (!isWarn) {
          return false;
        }
      } else if (diagSeverity === "info") {
        const isInfo =
          sev === "info" ||
          sev === "informational" ||
          DIAGNOSTIC_SEVERITY_PATTERN.info.test(
            `${event.message ?? ""} ${event.detail ?? ""}`,
          );
        if (!isInfo) {
          return false;
        }
      }
      if (q) {
        const haystack = `${event.source ?? ""} ${event.target_id ?? event.worker_id ?? ""} ${
          event.message ?? ""
        } ${event.detail ?? ""}`;
        if (diagSearchPattern) {
          if (!diagSearchPattern.test(haystack)) {
            return false;
          }
        } else if (!haystack.toLowerCase().includes(q)) {
          return false;
        }
      }
      return true;
    });
  }, [diagnostics, diagSeverity, diagQuery, diagSearchPattern]);

  const handleClear = () => {
    setLines([]);
  };

  const handleClearDiagnostics = () => {
    setDiagnostics([]);
  };

  const handleCopy = () => {
    const text =
      logsTab === "workers"
        ? visibleLines.map((l) => l.text).join("\n")
        : visibleDiagnostics
            .map((d) => `${formatDiagTimestamp((d.ts_ms ?? d.timestamp))} ${d.message ?? ""}`)
            .join("\n");
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(text).catch(() => undefined);
    }
  };

  const iconButtonClass =
    "flex h-6 w-6 items-center justify-center rounded border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]";

  const textButtonClass =
    "flex h-6 items-center gap-1 rounded border border-[var(--border-subtle)] px-1.5 text-[11px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]";

  return (
    <div
      className={`arena-glass-floating fixed bottom-0 left-0 right-0 z-40 flex flex-col overflow-hidden border-t border-[var(--glass-border)] backdrop-blur-xl transition-[height] duration-200 ease-out ${
        open ? "h-72" : "h-8"
      }`}
    >
      {open ? (
        <>
          <div className="flex h-8 shrink-0 items-center gap-2 px-3">
            <div className="flex h-6 shrink-0 items-center gap-1.5 rounded border border-[var(--glass-border)] bg-[var(--bg-elevated)] px-1.5 backdrop-blur-md">
              <Terminal className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" />
              <span className="shrink-0 text-xs font-medium text-[var(--text-primary)]">
                Worker Logs
              </span>
            </div>
            <button
              type="button"
              onClick={() => setLogsTab("workers")}
              aria-pressed={logsTab === "workers"}
              title="Live worker log stream."
              className={`h-6 shrink-0 rounded border px-2 text-[11px] transition-colors ${
                logsTab === "workers"
                  ? "border-[var(--glass-border)] bg-[var(--bg-elevated)] text-[var(--text-primary)]"
                  : "border-transparent text-[var(--text-muted)] hover:text-[var(--text-secondary)]"
              }`}
            >
              Worker Logs
            </button>
            <button
              type="button"
              onClick={() => setLogsTab("diagnostics")}
              aria-pressed={logsTab === "diagnostics"}
              title="Diagnostics and action logs."
              className={`relative h-6 shrink-0 rounded border px-2 text-[11px] transition-colors ${
                logsTab === "diagnostics"
                  ? "border-[var(--glass-border)] bg-[var(--bg-elevated)] text-[var(--text-primary)]"
                  : "border-transparent text-[var(--text-muted)] hover:text-[var(--text-secondary)]"
              }`}
            >
              Diagnostics &amp; Action Logs
              {diagnosticsErrorCount > 0 && (
                <span className="ml-1.5 rounded border border-[var(--status-err)] px-1 font-mono-num text-[10px] leading-4 text-[var(--status-err)]">
                  {diagnosticsErrorCount}
                </span>
              )}
            </button>
            {logsTab === "workers" && (
              <span className="shrink-0 font-mono-num text-[11px] text-[var(--text-muted)]">
                {lines.length} lines
              </span>
            )}
            {logsTab === "workers" && errorCount > 0 && (
              <span className="shrink-0 rounded border border-[var(--status-err)] px-1 font-mono-num text-[10px] leading-4 text-[var(--status-err)]">
                {errorCount} err
              </span>
            )}
            {logsTab === "diagnostics" && diagnosticsErrorCount > 0 && (
              <span className="shrink-0 rounded border border-[var(--status-err)] px-1 font-mono-num text-[10px] leading-4 text-[var(--status-err)]">
                {diagnosticsErrorCount} diag err
              </span>
            )}
            <span className="min-w-2 flex-1" />
            {logsTab === "workers" && (
              <>
                <select
                  value={workerFilter}
                  onChange={(e) => setWorkerFilter(e.target.value)}
                  title="Filter log lines by worker ID."
                  className="h-6 rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-1.5 text-[11px] text-[var(--text-primary)] outline-none"
                >
                  <option value="all">All Workers</option>
                  {workerIds.map((id) => (
                    <option key={id} value={id}>
                      {id}
                    </option>
                  ))}
                </select>
                <div className="flex shrink-0 items-center gap-0.5 rounded border border-[var(--border-subtle)] p-0.5">
                  {LEVEL_OPTIONS.map((opt) => {
                    const active = levelFilter === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        onClick={() => setLevelFilter(opt.value)}
                        title={
                          opt.value === "errors"
                            ? "Show lines that match error and sanitizer patterns."
                            : opt.value === "coverage"
                              ? "Show lines that report coverage progress."
                              : "Show every buffered log line."
                        }
                        className={`h-5 rounded px-1.5 text-[11px] ${
                          active
                            ? "bg-[var(--bg-elevated)] text-[var(--text-primary)]"
                            : "text-[var(--text-muted)] hover:text-[var(--text-secondary)]"
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Search className="h-3 w-3 text-[var(--text-muted)]" />
                  <input
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Search regex"
                    spellCheck={false}
                    title="Filter lines by plain text or a case insensitive regex."
                    className={`h-6 w-40 rounded border bg-[var(--bg-elevated)] px-1.5 font-mono text-[11px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)] ${
                      invalidRegex
                        ? "border-[var(--status-err)]"
                        : "border-[var(--border-subtle)]"
                    }`}
                  />
                </div>
                <button
                  type="button"
                  onClick={() => setAutoScroll((v) => !v)}
                  title="Keep the view pinned to the newest log line."
                  className={`${textButtonClass} ${
                    autoScroll
                      ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                      : ""
                  }`}
                >
                  Auto-scroll
                </button>
                <button
                  type="button"
                  onClick={() => setPaused((v) => !v)}
                  title={paused ? "Resume the live log stream." : "Pause the live log stream."}
                  className={iconButtonClass}
                >
                  {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                </button>
                <button
                  type="button"
                  onClick={handleCopy}
                  title="Copy the visible log lines to the clipboard."
                  className={iconButtonClass}
                >
                  <Copy className="h-3 w-3" />
                </button>
                <button
                  type="button"
                  onClick={handleClear}
                  title="Clear the buffered log lines."
                  className={iconButtonClass}
                >
                  <Eraser className="h-3 w-3" />
                </button>
              </>
            )}
            {logsTab === "diagnostics" && (
              <>
                <select
                  value={diagSeverity}
                  onChange={(e) => setDiagSeverity(e.target.value as DiagnosticSeverity)}
                  title="Filter diagnostics by severity."
                  className="h-6 rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-1.5 text-[11px] text-[var(--text-primary)] outline-none"
                >
                  {SEVERITY_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
                <div className="flex shrink-0 items-center gap-1">
                  <Search className="h-3 w-3 text-[var(--text-muted)]" />
                  <input
                    value={diagQuery}
                    onChange={(e) => setDiagQuery(e.target.value)}
                    placeholder="Search regex"
                    spellCheck={false}
                    title="Filter diagnostics by plain text or a case insensitive regex."
                    className={`h-6 w-40 rounded border bg-[var(--bg-elevated)] px-1.5 font-mono text-[11px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)] ${
                      diagInvalidRegex
                        ? "border-[var(--status-err)]"
                        : "border-[var(--border-subtle)]"
                    }`}
                  />
                </div>
                <button
                  type="button"
                  onClick={() => setDiagAutoScroll((v) => !v)}
                  title="Keep the diagnostics view pinned to the newest entry."
                  className={`${textButtonClass} ${
                    diagAutoScroll
                      ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                      : ""
                  }`}
                >
                  Auto-scroll
                </button>
                <button
                  type="button"
                  onClick={() => void loadDiagnostics(true)}
                  title="Refresh diagnostics now."
                  className={iconButtonClass}
                >
                  <RefreshCw
                    className={`h-3 w-3 ${diagLoading ? "animate-spin" : ""}`}
                  />
                </button>
                <button
                  type="button"
                  onClick={() => setDiagPaused((v) => !v)}
                  title={diagPaused ? "Resume diagnostics polling." : "Pause diagnostics polling."}
                  className={iconButtonClass}
                >
                  {diagPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                </button>
                <button
                  type="button"
                  onClick={handleCopy}
                  title="Copy the visible diagnostics to the clipboard."
                  className={iconButtonClass}
                >
                  <Copy className="h-3 w-3" />
                </button>
                <button
                  type="button"
                  onClick={handleClearDiagnostics}
                  title="Clear buffered diagnostics."
                  className={iconButtonClass}
                >
                  <Eraser className="h-3 w-3" />
                </button>
              </>
            )}
            <button
              type="button"
              onClick={onToggle}
              title="Collapse the log drawer."
              className={iconButtonClass}
            >
              <X className="h-3 w-3" />
            </button>
          </div>
          {logsTab === "workers" ? (
            <div
              ref={scrollRef}
              className="min-h-0 flex-1 overflow-auto px-3 py-1 font-mono text-[11px] leading-5"
            >
              {visibleLines.length === 0 ? (
                <div className="py-2 text-[var(--text-muted)]">
                  No worker log lines yet.
                </div>
              ) : (
                visibleLines.map((line, idx) => (
                  <div
                    key={`${line.timestamp ?? "t"}-${idx}`}
                    className="flex items-start gap-2 whitespace-pre-wrap break-words"
                  >
                    <span className="shrink-0 text-[var(--text-muted)]">
                      {typeof line.timestamp === "number"
                        ? formatTimestamp(line.timestamp)
                        : ""}
                    </span>
                    {line.worker_id && (
                      <span className="shrink-0 text-[var(--accent-primary)]">
                        [{line.worker_id}]
                      </span>
                    )}
                    <span className="min-w-0 flex-1 text-[var(--text-primary)]">
                      <AnsiLine text={line.text} />
                    </span>
                  </div>
                ))
              )}
            </div>
          ) : (
            <div
              ref={diagScrollRef}
              className="min-h-0 flex-1 overflow-auto px-3 py-1 font-mono text-[11px] leading-5"
            >
              {diagError && (
                <div className="py-1 text-[var(--status-err)]">{diagError}</div>
              )}
              {visibleDiagnostics.length === 0 && !diagError ? (
                <div className="py-2 text-[var(--text-muted)]">
                  {diagLoading ? "Loading diagnostics..." : "No diagnostics yet."}
                </div>
              ) : (
                visibleDiagnostics.map((event, idx) => {
                  const sev = String((event.level ?? event.severity) ?? "info").toLowerCase();
                  const sevClass =
                    sev === "error" || sev === "fatal" || sev === "critical"
                      ? "text-[var(--status-err)]"
                      : sev === "warn" || sev === "warning"
                        ? "text-[var(--status-warn)]"
                        : "text-[var(--text-muted)]";
                  return (
                    <div
                      key={`${(event.ts_ms ?? event.timestamp) ?? "t"}-${idx}`}
                      className="flex items-start gap-2 whitespace-pre-wrap break-words"
                    >
                      <span className="shrink-0 text-[var(--text-muted)]">
                        {formatDiagTimestamp((event.ts_ms ?? event.timestamp))}
                      </span>
                      <span className={`shrink-0 uppercase ${sevClass}`}>{sev}</span>
                      {(event.target_id ?? event.worker_id) && (
                        <span className="shrink-0 text-[var(--accent-primary)]">
                          [{event.target_id ?? event.worker_id}]
                        </span>
                      )}
                      <span className="min-w-0 flex-1 text-[var(--text-primary)]">
                        {event.message}
                        {event.detail ? `: ${event.detail}` : ""}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          )}
        </>
      ) : (
        <button
          type="button"
          onClick={onToggle}
          title="Expand the log drawer."
          className="flex h-8 w-full items-center gap-2 px-3 text-left"
        >
          <Terminal className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" />
          <span className="text-xs font-medium text-[var(--text-primary)]">
            Worker Logs
          </span>
          <span className="font-mono-num text-[11px] text-[var(--text-muted)]">
            {lines.length} lines
          </span>
          {errorCount > 0 && (
            <span className="rounded border border-[var(--status-err)] px-1 font-mono-num text-[10px] leading-4 text-[var(--status-err)]">
              {errorCount} err
            </span>
          )}
          <span className="min-w-2 flex-1" />
          <ChevronUp className="h-3.5 w-3.5 text-[var(--text-secondary)]" />
        </button>
      )}
    </div>
  );
}