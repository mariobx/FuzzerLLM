import { useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronUp,
  Eraser,
  Pause,
  Play,
  Search,
  Terminal,
  X,
} from "lucide-react";
import AnsiLine from "./AnsiLine";
import { arenaWs } from "../lib/wsClient";
import type { LogLine } from "../types/protocol";

export interface LogsDrawerProps {
  open: boolean;
  onToggle: () => void;
  initialWorkerFilter?: string;
}

const MAX_BUFFER_LINES = 1500;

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

function formatTimestamp(tsMs: number): string {
  const d = new Date(tsMs);
  const pad = (n: number, width = 2) => String(n).padStart(width, "0");
  const hh = pad(d.getHours());
  const mm = pad(d.getMinutes());
  const ss = pad(d.getSeconds());
  const mmm = pad(d.getMilliseconds(), 3);
  return `${hh}:${mm}:${ss}.${mmm}`;
}

export function LogsDrawer({ open, onToggle, initialWorkerFilter }: LogsDrawerProps) {
  const [lines, setLines] = useState<LogLine[]>([]);
  const [workerFilter, setWorkerFilter] = useState<string>("all");
  const [levelFilter, setLevelFilter] = useState<LevelFilter>("all");
  const [query, setQuery] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);
  const [paused, setPaused] = useState(false);

  const pausedRef = useRef(paused);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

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

  const handleClear = () => {
    setLines([]);
  };

  const iconButtonClass =
    "flex h-6 w-6 items-center justify-center rounded border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]";

  const textButtonClass =
    "flex h-6 items-center gap-1 rounded border border-[var(--border-subtle)] px-1.5 text-[11px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]";

  return (
    <div
      className={`fixed bottom-0 left-0 right-0 z-40 flex flex-col overflow-hidden border-t border-[var(--border-default)] bg-[var(--bg-surface)] transition-[height] duration-200 ease-out ${
        open ? "h-72" : "h-8"
      }`}
    >
      {open ? (
        <>
          <div className="flex h-8 shrink-0 items-center gap-2 border-b border-[var(--border-subtle)] px-3">
            <Terminal className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" />
            <span className="shrink-0 text-xs font-medium text-[var(--text-primary)]">
              Worker Logs
            </span>
            <span className="shrink-0 font-mono-num text-[11px] text-[var(--text-muted)]">
              {lines.length} lines
            </span>
            {errorCount > 0 && (
              <span className="shrink-0 rounded border border-[var(--status-err)] px-1 font-mono-num text-[10px] leading-4 text-[var(--status-err)]">
                {errorCount} err
              </span>
            )}
            <span className="min-w-2 flex-1" />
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
                  invalidRegex ? "border-[var(--status-err)]" : "border-[var(--border-subtle)]"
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
              title={paused ? "Resume buffering new log lines." : "Stop buffering new log lines."}
              aria-label={paused ? "Resume log buffering" : "Pause log buffering"}
              className={iconButtonClass}
            >
              {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            </button>
            <button
              type="button"
              onClick={handleClear}
              title="Drop every buffered log line."
              aria-label="Clear buffered log lines"
              className={iconButtonClass}
            >
              <Eraser className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={onToggle}
              title="Collapse the worker logs bar."
              aria-label="Collapse worker logs"
              className={iconButtonClass}
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <div
            ref={scrollRef}
            className="min-h-0 flex-1 overflow-y-auto bg-[var(--bg-code)] px-3 py-1 font-mono text-[11px] leading-4"
          >
            {visibleLines.length === 0 ? (
              <div className="py-6 text-center text-[var(--text-muted)]">
                No log lines match the current filters.
              </div>
            ) : (
              visibleLines.map((line, idx) => (
                <div key={idx} className="flex items-baseline gap-2 whitespace-pre-wrap break-all">
                  <span className="shrink-0 font-mono-num text-[11px] text-[var(--text-muted)]">
                    {formatTimestamp(line.ts_ms)}
                  </span>
                  <span className="shrink-0 font-mono-num text-[11px] text-[var(--text-muted)]">
                    [{line.worker_id}@{line.host_id}]
                  </span>
                  <AnsiLine text={line.text} />
                </div>
              ))
            )}
          </div>
        </>
      ) : (
        <div
          className="flex h-8 w-full cursor-pointer items-center gap-2 px-3"
          role="button"
          tabIndex={0}
          onClick={onToggle}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              onToggle();
            }
          }}
        >
          <Terminal className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" />
          <span className="shrink-0 text-xs font-medium text-[var(--text-primary)]">
            Worker Logs
          </span>
          <span className="shrink-0 font-mono-num text-[11px] text-[var(--text-muted)]">
            {lines.length} lines
          </span>
          {errorCount > 0 && (
            <span className="shrink-0 rounded border border-[var(--status-err)] px-1 font-mono-num text-[10px] leading-4 text-[var(--status-err)]">
              {errorCount} err
            </span>
          )}
          <span className="min-w-2 flex-1" />
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onToggle();
            }}
            title="Expand the worker logs bar."
            aria-label="Expand worker logs"
            className={iconButtonClass}
          >
            <ChevronUp className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}
