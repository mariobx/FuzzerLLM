import React, { useEffect, useMemo, useRef, useState } from "react";
import AnsiLine from "../components/AnsiLine";
import { arenaWs } from "../lib/wsClient";
import { triggerAiBoost } from "../lib/api";
import type { LogLine, TargetSpec } from "../types/protocol";

type BoostStage =
  | "idle"
  | "analyzing_blockers"
  | "synthesizing_seeds"
  | "verifying_in_bwrap"
  | "injected";

interface BoostProgress {
  job_id?: string;
  stage?: BoostStage;
  cov_before?: number;
  cov_after?: number;
  message?: string;
  ts_ms?: number;
}

const STAGE_LABELS: Record<BoostStage, string> = {
  idle: "Waiting",
  analyzing_blockers: "Analyzing blockers",
  synthesizing_seeds: "Synthesizing seeds",
  verifying_in_bwrap: "Verifying in bwrap",
  injected: "Injected",
};

const STAGE_ORDER: BoostStage[] = [
  "idle",
  "analyzing_blockers",
  "synthesizing_seeds",
  "verifying_in_bwrap",
  "injected",
];

const LEVEL_FILTERS: Record<string, string> = {
  ALL: "ALL",
  ERRORS: "ERRORS/ASAN",
  COV: "COV EVENTS",
};

const MAX_BUFFERED_LINES = 1500;

function isValidRegExp(pattern: string): boolean {
  if (!pattern) {
    return true;
  }
  try {
    // eslint-disable-next-line no-new
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

function formatTs(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const msc = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${msc}`;
}

function matchesFilter(
  line: LogLine,
  host: string,
  worker: string,
  level: string,
  search: string
): boolean {
  if (host !== "all" && line.host_id !== host) {
    return false;
  }
  if (worker !== "all" && line.worker_id !== worker) {
    return false;
  }
  if (level !== "ALL") {
    const text = line.text ?? "";
    const needle =
      level === "ERRORS"
        ? /\b(ASAN|UBSAN|MSAN|LSAN|ERROR|crash|abort|fatal|runtime error|SUMMARY:)/i.test(
            text
          )
        : level === "COV"
        ? /\b(cov|coverage|edge|hit|new|found at|corpus)/i.test(text)
        : false;
    if (!needle) {
      return false;
    }
  }
  if (search) {
    if (!isValidRegExp(search)) {
      return false;
    }
    try {
      const re = new RegExp(search, "i");
      if (!re.test(line.text ?? "")) {
        return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}

export interface ConsoleBoostDrawerProps {
  open: boolean;
  initialTab?: "console" | "boost";
  initialTargetId?: string;
  targets: TargetSpec[];
  isReplay: boolean;
  onToggle: () => void;
}

const ConsoleBoostDrawer: React.FC<ConsoleBoostDrawerProps> = ({
  open,
  initialTab = "console",
  initialTargetId,
  targets,
  isReplay,
  onToggle,
}) => {
  const [tab, setTab] = useState<"console" | "boost">(initialTab);
  const [buffer, setBuffer] = useState<LogLine[]>([]);
  const [host, setHost] = useState<string>("all");
  const [worker, setWorker] = useState<string>("all");
  const [level, setLevel] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");
  const [paused, setPaused] = useState<boolean>(false);
  const [boostTargetId, setBoostTargetId] = useState<string | undefined>(
    initialTargetId
  );
  const [boostMode, setBoostMode] = useState<"seeds" | "evolve">("seeds");
  const [boostStage, setBoostStage] = useState<BoostStage>("idle");
  const [covBefore, setCovBefore] = useState<number | undefined>(undefined);
  const [covAfter, setCovAfter] = useState<number | undefined>(undefined);
  const [boostJobId, setBoostJobId] = useState<string | undefined>(undefined);
  const [boostError, setBoostError] = useState<string | undefined>(undefined);

  const logRingRef = useRef<LogLine[]>([]);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const boostListenerRef = useRef<(() => void) | null>(null);

  const hosts = useMemo(() => {
    const set = new Set<string>();
    for (const line of logRingRef.current) {
      if (line.host_id) {
        set.add(line.host_id);
      }
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [buffer]);

  const workers = useMemo(() => {
    const set = new Set<string>();
    for (const line of logRingRef.current) {
      if (line.worker_id) {
        set.add(line.worker_id);
      }
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [buffer]);

  const filtered = useMemo(() => {
    return buffer.filter((line) =>
      matchesFilter(line, host, worker, level, search)
    );
  }, [buffer, host, worker, level, search]);

  useEffect(() => {
    setBoostTargetId(initialTargetId);
  }, [initialTargetId]);

  useEffect(() => {
    if (boostTargetId !== undefined) {
      setBoostTargetId(boostTargetId);
    }
  }, [boostTargetId]);

  useEffect(() => {
    const handler = (event: Event) => {
      const detail = (event as CustomEvent).detail as BoostProgress;
      if (!detail || typeof detail !== "object") {
        return;
      }
      const nextStage = detail.stage ?? boostStage;
      setBoostStage(nextStage);
      if (typeof detail.cov_before === "number") {
        setCovBefore(detail.cov_before);
      }
      if (typeof detail.cov_after === "number") {
        setCovAfter(detail.cov_after);
      }
      if (typeof detail.job_id === "string") {
        setBoostJobId(detail.job_id);
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("boost_progress", handler);
    }
    return () => {
      if (typeof document !== "undefined") {
        document.removeEventListener("boost_progress", handler);
      }
    };
  }, [boostStage]);

  useEffect(() => {
    const off = arenaWs.onTelemetry(() => {
      const entries = arenaWs.logRingData.getAll();
      logRingRef.current = entries;
      setBuffer(entries);
    });
    return off;
  }, []);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el || paused) {
      return;
    }
    el.scrollTop = el.scrollHeight;
  }, [filtered, paused]);

  const handleClear = (): void => {
    logRingRef.current = [];
    arenaWs.logRingData.clear();
    setBuffer([]);
    setSearch("");
    setHost("all");
    setWorker("all");
    setLevel("ALL");
  };

  const handleLaunchBoost = async (): Promise<void> => {
    setBoostError(undefined);
    if (!boostTargetId) {
      setBoostError("Select a target first.");
      return;
    }
    if (isReplay) {
      return;
    }
    setBoostStage("analyzing_blockers");
    setCovBefore(undefined);
    setCovAfter(undefined);
    try {
      const res = await triggerAiBoost(boostTargetId, boostMode);
      if (res && res.job_id) {
        setBoostJobId(res.job_id);
      }
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "AI boost launch failed";
      setBoostError(message);
      setBoostStage("idle");
    }
  };

  const boostIndex = STAGE_ORDER.indexOf(boostStage);

  return (
    <div
      className="arena-boost-drawer"
      style={{
        position: "fixed",
        left: 0,
        right: 0,
        bottom: 0,
        zIndex: 1000,
        background: "#050507",
        borderTop: open ? "2px solid #ff1e38" : "2px solid #1a1a20",
        transition: "border-color 0.2s ease-in-out",
        boxShadow: "0 -8px 24px rgba(0, 0, 0, 0.5)",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "6px 12px",
          borderBottom: "1px solid #1a1a20",
          cursor: "row-resize",
        }}
        onClick={onToggle}
      >
        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setTab("console");
            }}
            style={{
              background: tab === "console" ? "#ff1e38" : "#14141a",
              color: tab === "console" ? "#ffffff" : "#a1a1aa",
              border: "1px solid #27272e",
              borderRadius: 6,
              padding: "4px 12px",
              cursor: "pointer",
              fontSize: 12,
              fontWeight: 600,
            }}
          >
            Raw Worker Console
          </button>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setTab("boost");
            }}
            style={{
              background: tab === "boost" ? "#ff1e38" : "#14141a",
              color: tab === "boost" ? "#ffffff" : "#a1a1aa",
              border: "1px solid #27272e",
              borderRadius: 6,
              padding: "4px 12px",
              cursor: "pointer",
              fontSize: 12,
              fontWeight: 600,
            }}
          >
            Plateau AI Boost
          </button>
        </div>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            color: "#71717a",
            fontSize: 11,
            textTransform: "uppercase",
            letterSpacing: 0.5,
          }}
        >
          {boostJobId ? (
            <span style={{ color: "#22d3ee" }}>job {boostJobId}</span>
          ) : null}
          <span>{open ? "▲ Collapse" : "▼ Expand"}</span>
        </div>
      </div>

      {open ? (
        <div style={{ height: 360, display: "flex", flexDirection: "column" }}>
          {tab === "console" ? (
            <>
              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  gap: 8,
                  padding: "8px 12px",
                  borderBottom: "1px solid #14141a",
                }}
              >
                <select
                  aria-label="Host filter"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                  style={{
                    background: "#14141a",
                    color: "#e4e4e7",
                    border: "1px solid #27272e",
                    borderRadius: 6,
                    padding: "4px 8px",
                    fontSize: 12,
                  }}
                >
                  <option value="all">All Hosts</option>
                  {hosts.map((h) => (
                    <option key={h} value={h}>
                      {h}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Worker filter"
                  value={worker}
                  onChange={(e) => setWorker(e.target.value)}
                  style={{
                    background: "#14141a",
                    color: "#e4e4e7",
                    border: "1px solid #27272e",
                    borderRadius: 6,
                    padding: "4px 8px",
                    fontSize: 12,
                  }}
                >
                  <option value="all">All Workers</option>
                  {workers.map((w) => (
                    <option key={w} value={w}>
                      {w}
                    </option>
                  ))}
                </select>

                <div
                  style={{
                    display: "flex",
                    gap: 4,
                    alignItems: "center",
                  }}
                >
                  {(Object.keys(LEVEL_FILTERS) as string[]).map((key) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setLevel(key)}
                      style={{
                        background:
                          level === key ? "#ff1e38" : "#14141a",
                        color: level === key ? "#ffffff" : "#a1a1aa",
                        border: "1px solid #27272e",
                        borderRadius: 999,
                        padding: "3px 10px",
                        cursor: "pointer",
                        fontSize: 11,
                        fontWeight: 600,
                      }}
                    >
                      {LEVEL_FILTERS[key]}
                    </button>
                  ))}
                </div>

                <input
                  type="text"
                  aria-label="Regex or text search"
                  placeholder="regex / text search…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  style={{
                    background: "#14141a",
                    color: "#e4e4e7",
                    border:
                      search && !isValidRegExp(search)
                        ? "1px solid #ff1e38"
                        : "1px solid #27272e",
                    borderRadius: 6,
                    padding: "4px 8px",
                    fontSize: 12,
                    minWidth: 180,
                  }}
                />

                <button
                  type="button"
                  onClick={() => setPaused((p) => !p)}
                  style={{
                    background: paused ? "#f59e0b" : "#14141a",
                    color: paused ? "#050507" : "#a1a1aa",
                    border: "1px solid #27272e",
                    borderRadius: 6,
                    padding: "4px 10px",
                    cursor: "pointer",
                    fontSize: 12,
                    fontWeight: 600,
                  }}
                >
                  {paused ? "▶ Resume Scroll" : "⏸ Pause Scroll"}
                </button>

                <button
                  type="button"
                  onClick={handleClear}
                  style={{
                    background: "#14141a",
                    color: "#f4f4f7",
                    border: "1px solid #27272e",
                    borderRadius: 6,
                    padding: "4px 10px",
                    cursor: "pointer",
                    fontSize: 12,
                    fontWeight: 600,
                  }}
                >
                  Clear
                </button>
              </div>

              <div
                ref={scrollRef}
                role="log"
                aria-live="off"
                style={{
                  flex: 1,
                  overflowY: "auto",
                  padding: "8px 12px",
                  fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                  fontSize: 12,
                  lineHeight: 1.5,
                  background: "#0a0a0d",
                }}
              >
                {filtered.length === 0 ? (
                  <div style={{ color: "#71717a", padding: 8 }}>
                    No log lines match the current filters.
                  </div>
                ) : (
                  filtered.map((line, idx) => (
                    <div
                      key={`${line.host_id}-${line.worker_id}-${line.ts_ms}-${idx}`}
                      style={{ display: "flex", alignItems: "center", gap: 8 }}
                    >
                      <span style={{ color: "#52525b", flex: "0 0 auto" }}>
                        {formatTs(line.ts_ms)}
                      </span>
                      <span
                        style={{
                          color: "#38bdf8",
                          background: "#0e1a24",
                          border: "1px solid #1a2b38",
                          borderRadius: 4,
                          padding: "0 6px",
                          fontSize: 10,
                        }}
                      >
                        {line.host_id}
                      </span>
                      <span
                        style={{
                          color: "#22d3ee",
                          background: "#0c2224",
                          border: "1px solid #15353a",
                          borderRadius: 4,
                          padding: "0 6px",
                          fontSize: 10,
                        }}
                      >
                        {line.worker_id}
                      </span>
                      <span style={{ flex: 1, minWidth: 0 }}>
                        <AnsiLine text={line.text} />
                      </span>
                    </div>
                  ))
                )}
              </div>
            </>
          ) : (
            <div
              style={{
                padding: 16,
                overflowY: "auto",
                display: "flex",
                flexDirection: "column",
                gap: 16,
              }}
            >
              <div>
                <div
                  style={{
                    color: "#a1a1aa",
                    fontSize: 11,
                    marginBottom: 6,
                    textTransform: "uppercase",
                    letterSpacing: 0.5,
                  }}
                >
                  Target
                </div>
                <select
                  aria-label="Boost target"
                  value={boostTargetId ?? ""}
                  disabled={isReplay}
                  onChange={(e) => setBoostTargetId(e.target.value)}
                  style={{
                    width: "100%",
                    maxWidth: 480,
                    background: "#14141a",
                    color: "#e4e4e7",
                    border: "1px solid #27272e",
                    borderRadius: 6,
                    padding: "6px 10px",
                    fontSize: 13,
                  }}
                >
                  <option value="">Select a target…</option>
                  {targets.map((t) => (
                    <option key={t.target_id} value={t.target_id}>
                      {t.target_id} ({t.language}/{t.engine})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <div
                  style={{
                    color: "#a1a1aa",
                    fontSize: 11,
                    marginBottom: 6,
                    textTransform: "uppercase",
                    letterSpacing: 0.5,
                  }}
                >
                  Mode
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  {(
                    [
                      ["seeds", "Synthesize G2FUZZ Seeds"],
                      ["evolve", "Evolve Harness"],
                    ] as Array<["seeds" | "evolve", string]>
                  ).map(([value, label]) => (
                    <button
                      key={value}
                      type="button"
                      disabled={isReplay}
                      onClick={() => setBoostMode(value)}
                      style={{
                        background:
                          boostMode === value ? "#ff1e38" : "#14141a",
                        color:
                          boostMode === value
                            ? "#ffffff"
                            : isReplay
                            ? "#52525b"
                            : "#a1a1aa",
                        border: "1px solid #27272e",
                        borderRadius: 6,
                        padding: "6px 12px",
                        cursor: isReplay ? "not-allowed" : "pointer",
                        fontSize: 12,
                        fontWeight: 600,
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <button
                type="button"
                onClick={handleLaunchBoost}
                disabled={isReplay || !boostTargetId}
                style={{
                  alignSelf: "flex-start",
                  background:
                    isReplay || !boostTargetId ? "#3f3f46" : "#ff1e38",
                    color: "#ffffff",
                    border: "1px solid #ff1e38",
                    borderRadius: 6,
                    padding: "8px 18px",
                    cursor: isReplay || !boostTargetId ? "not-allowed" : "pointer",
                    fontSize: 13,
                    fontWeight: 700,
                    letterSpacing: 0.3,
                }}
              >
                ⚡ LAUNCH AI BOOST
              </button>

              {boostError ? (
                <div
                  style={{
                    color: "#ff1e38",
                    fontSize: 12,
                    border: "1px solid #3a1520",
                    background: "#140809",
                    borderRadius: 6,
                    padding: "8px 10px",
                  }}
                >
                  {boostError}
                </div>
              ) : null}

              <div>
                <div
                  style={{
                    color: "#a1a1aa",
                    fontSize: 11,
                    marginBottom: 8,
                    textTransform: "uppercase",
                    letterSpacing: 0.5,
                  }}
                >
                  Progress Timeline
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                  {STAGE_ORDER.map((stage, i) => {
                    const done = i < boostIndex;
                    const active = i === boostIndex;
                    return (
                      <div
                        key={stage}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 6,
                        }}
                      >
                        <div
                          style={{
                            width: 26,
                            height: 26,
                            borderRadius: 999,
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "center",
                            fontSize: 12,
                            fontWeight: 700,
                            background: active
                              ? "#ff1e38"
                              : done
                              ? "#10b981"
                              : "#1a1a20",
                            color: active || done ? "#ffffff" : "#52525b",
                            border: "1px solid #27272e",
                          }}
                        >
                          {done ? "✓" : i + 1}
                        </div>
                        <span
                          style={{
                            color: active
                              ? "#f4f4f7"
                              : done
                              ? "#10b981"
                              : "#71717a",
                            fontSize: 11,
                            fontWeight: active ? 700 : 500,
                          }}
                        >
                          {STAGE_LABELS[stage]}
                        </span>
                        {i < STAGE_ORDER.length - 1 ? (
                          <div
                            style={{
                              width: 20,
                              height: 2,
                              background: done ? "#10b981" : "#27272e",
                            }}
                          />
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              </div>

              {(covBefore !== undefined || covAfter !== undefined) && (
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 12,
                    padding: "8px 12px",
                    border: "1px solid #27272e",
                    borderRadius: 6,
                    background: "#0a0a0d",
                  }}
                >
                  <div style={{ fontSize: 12, color: "#a1a1aa" }}>
                    Coverage delta:
                  </div>
                  <div
                    style={{
                      fontSize: 12,
                      color: "#a1a1aa",
                    }}
                  >
                    before{" "}
                    <span style={{ color: "#f4f4f7", fontWeight: 700 }}>
                      {covBefore}
                    </span>
                  </div>
                  <div
                    style={{
                      fontSize: 12,
                      color:
                        covAfter !== undefined && covAfter >= (covBefore ?? 0)
                          ? "#10b981"
                          : "#ff1e38",
                      fontWeight: 700,
                    }}
                  >
                    → {covAfter !== undefined ? covAfter : "—"}
                  </div>
                  {covBefore !== undefined && covAfter !== undefined ? (
                    <span
                      style={{
                        fontSize: 11,
                        fontWeight: 700,
                        color:
                          covAfter - covBefore > 0
                            ? "#10b981"
                            : "#ff1e38",
                        background:
                          covAfter - covBefore > 0
                            ? "#0c2214"
                            : "#3a1520",
                        border:
                          covAfter - covBefore > 0
                            ? "1px solid #153a24"
                            : "1px solid #3a1520",
                        borderRadius: 4,
                        padding: "1px 6px",
                      }}
                    >
                      {covAfter - covBefore > 0 ? "+" : ""}
                      {covAfter - covBefore} edges
                    </span>
                  ) : null}
                </div>
              )}
            </div>
          )}
        </div>
      ) : null}
    </div>
  );
};

export default ConsoleBoostDrawer;
