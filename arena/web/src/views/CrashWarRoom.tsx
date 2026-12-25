import React, { useEffect, useMemo, useState } from "react";
import {
  fetchCrashes,
  fetchCrashHex,
  replayCrash,
  minimizeCrash,
  bisectCrash,
  fetchCrashSarif,
  crashDownloadUrl,
  triageCrash,
  fetchCrashAdvisory,
  fetchCrashRootCause,
  fetchCrashDetail,
} from "../lib/api";
import type {
  CrashTriageReport,
  CrashAdvisoryReport,
  CrashRootCauseReport,
} from "../lib/api";
import type {
  CrashRecord,
  CrashSummary,
  HexRow,
  ReplayReport,
  MinimizeReport,
} from "../types/protocol";

const CRIMSON = "#ff1e38";

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  FUNCTIONAL: 4,
};

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: CRIMSON,
  HIGH: CRIMSON,
  MEDIUM: "#f59e0b",
  LOW: "#64748b",
  FUNCTIONAL: "#64748b",
};

const FALSE_RISK_COLORS: Record<string, string> = {
  VERIFIED: "#10b981",
  "LIKELY FP": "#f59e0b",
  true_bug: "#10b981",
  likely_false_crash: "#f59e0b",
  needs_review: "#38bdf8",
};

const SANITIZER_PATTERNS = ["__asan_", "libFuzzer", "runtime."];

function isSanitizerFrame(frame: string): boolean {
  return SANITIZER_PATTERNS.some((p) => frame.includes(p));
}

function severityColor(severity: string): string {
  return SEVERITY_COLORS[severity.toUpperCase()] ?? "#64748b";
}

function falseRiskColor(risk: string): string {
  return FALSE_RISK_COLORS[risk] ?? "#64748b";
}

function shortSha(commit: string | null): string {
  if (!commit) return "";
  return commit.slice(0, 10);
}

function truncateSignature(signature: string): string {
  return signature.length > 16 ? signature.slice(0, 16) : signature;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatPct(value: number): string {
  return `${value.toFixed(1)}%`;
}

interface HexViewerProps {
  rows: HexRow[];
  hoveredByte: number | null;
  onHoverByte: (index: number | null) => void;
  totalBytes: number;
}

function HexViewer({ rows, hoveredByte, onHoverByte, totalBytes }: HexViewerProps) {
  return (
    <div className="rounded border border-slate-700 bg-slate-950/60 p-3 font-mono text-xs">
      <div className="mb-2 flex items-center justify-between text-slate-400">
        <span>HEX / ASCII PAYLOAD</span>
        <span>{totalBytes} bytes</span>
      </div>
      <div className="max-h-72 overflow-auto">
        {rows.map((row, rowIndex) => {
          const hexCells: string[] = Array.isArray(row.hex_bytes)
            ? row.hex_bytes
            : Array.isArray(row.bytes)
            ? row.bytes.map((b) => b.toString(16).padStart(2, "0"))
            : [];
          return (
            <div key={rowIndex} className="flex items-center gap-1">
              <span className="w-16 shrink-0 text-slate-500">
                {row.offset.toString(16).padStart(8, "0")}
              </span>
              {hexCells.map((hexStr, byteIndex) => {
                const globalIndex = row.offset + byteIndex;
                const isHovered = hoveredByte === globalIndex;
                return (
                  <span
                    key={byteIndex}
                    onMouseEnter={() => onHoverByte(globalIndex)}
                    onMouseLeave={() => onHoverByte(null)}
                    className={
                      "inline-block w-5 text-center cursor-pointer " +
                      (isHovered
                        ? "text-white font-bold"
                        : "text-emerald-300")
                    }
                    style={isHovered ? { color: CRIMSON } : undefined}
                  >
                    {hexStr}
                  </span>
                );
              })}
              <span className="mx-1 text-slate-600">|</span>
              {(row.ascii ?? "").split("").map((ch, charIndex) => {
                const globalIndex = row.offset + charIndex;
                const isHovered = hoveredByte === globalIndex;
                const display = ch === "\0" ? "." : ch;
                return (
                  <span
                    key={charIndex}
                    onMouseEnter={() => onHoverByte(globalIndex)}
                    onMouseLeave={() => onHoverByte(null)}
                    className={
                      "inline-block w-5 text-center cursor-pointer " +
                      (isHovered ? "font-bold" : "text-slate-400")
                    }
                    style={isHovered ? { color: CRIMSON } : undefined}
                  >
                    {display}
                  </span>
                );
              })}
            </div>
          );
        })}
        {rows.length === 0 && (
          <div className="py-6 text-center text-slate-500">
            No payload available.
          </div>
        )}
      </div>
    </div>
  );
}

interface StackTraceProps {
  trace: string;
}

function StackTrace({ trace }: StackTraceProps) {
  const lines = useMemo(() => {
    if (!trace) return [];
    return trace.split("\n");
  }, [trace]);

  return (
    <div className="rounded border border-slate-700 bg-slate-950/60 p-3 font-mono text-xs">
      <div className="mb-2 text-slate-400">STACK TRACE</div>
      <div className="max-h-64 overflow-auto">
        {lines.map((line, index) => {
          const dim = isSanitizerFrame(line);
          return (
            <div
              key={index}
              className="whitespace-pre leading-5"
              style={{
                color: dim ? "#475569" : "#ffffff",
                opacity: dim ? 0.6 : 1,
              }}
            >
              {line || "\u00a0"}
            </div>
          );
        })}
        {lines.length === 0 && (
          <div className="py-6 text-center text-slate-500">
            No stack trace available.
          </div>
        )}
      </div>
    </div>
  );
}

export interface CrashWarRoomProps {
  isReplay: boolean;
}

export default function CrashWarRoom({ isReplay }: CrashWarRoomProps) {
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [securityOnly, setSecurityOnly] = useState<boolean>(false);
  const [search, setSearch] = useState<string>("");
  const [crashes, setCrashes] = useState<CrashSummary[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [selected, setSelected] = useState<CrashSummary | null>(null);
  const [record, setRecord] = useState<CrashRecord | null>(null);
  const [hexRows, setHexRows] = useState<HexRow[]>([]);
  const [hexTotalBytes, setHexTotalBytes] = useState<number>(0);
  const [hoveredByte, setHoveredByte] = useState<number | null>(null);

  const [replay, setReplay] = useState<ReplayReport | null>(null);
  const [minimize, setMinimize] = useState<MinimizeReport | null>(null);
  const [culpritCommit, setCulpritCommit] = useState<string | null>(null);
  const [culpritMsg, setCulpritMsg] = useState<string | null>(null);
  const [culpritFile, setCulpritFile] = useState<string | null>(null);
  const [culpritLine, setCulpritLine] = useState<number | null>(null);
  const [bisecting, setBisecting] = useState<boolean>(false);
  const [bisectStatus, setBisectStatus] = useState<string | null>(null);

  const [triage, setTriage] = useState<CrashTriageReport | null>(null);
  const [triaging, setTriaging] = useState<boolean>(false);

  const [advisory, setAdvisory] = useState<CrashAdvisoryReport | null>(null);
  const [loadingAdvisory, setLoadingAdvisory] = useState<boolean>(false);
  const [copiedAdvisory, setCopiedAdvisory] = useState<boolean>(false);

  const [rootCause, setRootCause] = useState<CrashRootCauseReport | null>(null);
  const [rootCauseLoading, setRootCauseLoading] = useState<boolean>(false);
  const [rootCauseError, setRootCauseError] = useState<string | null>(null);
  const [copiedDiff, setCopiedDiff] = useState<boolean>(false);

  const severityPills = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "FUNCTIONAL"];

  const sortedCrashes = useMemo(() => {
    return [...crashes].sort((a, b) => {
      const sa = SEVERITY_ORDER[a.severity.toUpperCase()] ?? 99;
      const sb = SEVERITY_ORDER[b.severity.toUpperCase()] ?? 99;
      if (sa !== sb) return sa - sb;
      return (b.first_seen_ms ?? 0) - (a.first_seen_ms ?? 0);
    });
  }, [crashes]);

  const filteredCrashes = useMemo(() => {
    return sortedCrashes.filter((c) => {
      if (severityFilter !== "ALL" && severityColor(c.severity) !== severityColor(severityFilter)) {
        return false;
      }
      if (securityOnly && !c.is_security_impact) {
        return false;
      }
      if (search.trim()) {
        const q = search.toLowerCase();
        const haystack = [
          c.signature,
          c.error_kind,
          c.top_frame,
          c.id,
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(q)) {
          return false;
        }
      }
      return true;
    });
  }, [sortedCrashes, severityFilter, securityOnly, search]);

  async function loadCrashes() {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchCrashes();
      setCrashes(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load crashes");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadCrashes();
  }, []);

  async function selectCrash(crash: CrashSummary) {
    setSelected(crash);
    setReplay(null);
    setMinimize(null);
    setCulpritCommit(crash.culprit_commit ?? null);
    setCulpritMsg(null);
    setCulpritFile(null);
    setCulpritLine(null);
    setBisecting(false);
    setBisectStatus(null);
    setHoveredByte(null);
    setRecord(null);
    setHexRows([]);
    setHexTotalBytes(0);
    setTriage(null);
    setTriaging(false);
    setAdvisory(null);
    setLoadingAdvisory(false);
    setCopiedAdvisory(false);
    setRootCause(null);
    setRootCauseError(null);
    setCopiedDiff(false);
    try {
      const detail = await fetchCrashDetail(crash.id);
      setRecord(detail as CrashRecord);
    } catch {
      /* no-op */
    }
  }

  async function loadHex(crash: CrashSummary) {
    try {
      const data = await fetchCrashHex(crash.id);
      setHexRows(data.hex_rows);
      setHexTotalBytes(data.total_bytes);
    } catch {
      setHexRows([]);
      setHexTotalBytes(0);
    }
  }

  async function handleReplay() {
    if (!selected) return;
    try {
      const report = await replayCrash(selected.id, 5);
      setReplay(report);
    } catch {
      /* ignore replay errors */
    }
  }

  async function handleMinimize() {
    if (!selected) return;
    try {
      const report = await minimizeCrash(selected.id);
      setMinimize(report);
      // Refresh hex to reflect minimized payload
      await loadHex(selected);
    } catch {
      /* ignore minimize errors */
    }
  }

  async function handleBisect() {
    if (!selected) return;
    setBisecting(true);
    setBisectStatus("Starting bisect…");
    try {
      const report = await bisectCrash(selected.id);
      const culpritCommit =
        report?.culprit_commit ??
        (report && typeof report === "object" && "culprit_commit" in report
          ? (report as { culprit_commit?: string | null }).culprit_commit
          : null);
      if (culpritCommit) {
        setCulpritCommit(culpritCommit);
        setCulpritMsg(
          (report as { culprit_commit_msg?: string | null })?.culprit_commit_msg ?? null
        );
        setCulpritFile(
          (report as { culprit_file?: string | null })?.culprit_file ?? null
        );
        setCulpritLine(
          (report as { culprit_line?: number | null })?.culprit_line ?? null
        );
        setBisectStatus("done");
        setBisecting(false);
        if (selected) {
          setSelected({ ...selected, culprit_commit: culpritCommit });
        }
      }
    } catch {
      setBisectStatus("Bisect failed");
      setBisecting(false);
    }
  }

  async function handleTriage() {
    if (!selected) return;
    setTriaging(true);
    try {
      const report = await triageCrash(selected.id);
      setTriage(report);
      await loadCrashes();
    } catch {
      /* ignore triage errors */
    } finally {
      setTriaging(false);
    }
  }

  async function handleFetchAdvisory() {
    if (!selected) return;
    setLoadingAdvisory(true);
    setCopiedAdvisory(false);
    try {
      const rep = await fetchCrashAdvisory(selected.id);
      setAdvisory(rep);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to generate security advisory");
    } finally {
      setLoadingAdvisory(false);
    }
  }

  async function handleAnalyzeRootCause() {
    if (!selected) return;
    setRootCauseLoading(true);
    setRootCauseError(null);
    setCopiedDiff(false);
    try {
      const report = await fetchCrashRootCause(selected.id);
      setRootCause(report);
    } catch (e) {
      setRootCauseError(e instanceof Error ? e.message : "Failed to analyze root cause");
    } finally {
      setRootCauseLoading(false);
    }
  }

  async function handleCopyDiff() {
    if (!rootCause || !rootCause.unified_diff_hint) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(rootCause.unified_diff_hint);
        setCopiedDiff(true);
        window.setTimeout(() => setCopiedDiff(false), 1500);
      }
    } catch {
      /* ignore copy failures */
    }
  }

  async function handleCopyAdvisory() {
    if (!advisory) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(advisory.advisory_markdown);
        setCopiedAdvisory(true);
        window.setTimeout(() => setCopiedAdvisory(false), 1500);
      }
    } catch {
      /* ignore copy failures */
    }
  }

  function handleExportSarif() {
    if (!selected) return;
    fetchCrashSarif(selected.id)
      .then((res) => {
        const sarifObj =
          res && typeof res === "object" && "sarif" in res && res.sarif
            ? res.sarif
            : res;
        const blob = new Blob([JSON.stringify(sarifObj, null, 2)], {
          type: "application/json",
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        const sig = selected.signature.replace(/[^a-zA-Z0-9_-]/g, "_");
        a.href = url;
        a.download = `crash_${sig}.sarif.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      })
      .catch(() => {
        /* ignore sarif errors */
      });
  }

  function handleDownloadRaw() {
    if (!selected) return;
    window.open(crashDownloadUrl(selected.id), "_blank", "noopener");
  }

  useEffect(() => {
    if (!selected) return;
    loadHex(selected);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected]);

  function onCrash(ev: Event) {
    const detail = (ev as CustomEvent).detail;
    const crash = detail as {
      id?: string;
      culprit_commit?: string | null;
      culprit_commit_msg?: string | null;
      culprit_file?: string | null;
      culprit_line?: number | null;
    };
    if (crash.culprit_commit) {
      setCulpritCommit(crash.culprit_commit);
      setCulpritMsg(crash.culprit_commit_msg ?? null);
      setCulpritFile(crash.culprit_file ?? null);
      setCulpritLine(crash.culprit_line ?? null);
      if (selected) {
        setSelected({ ...selected, culprit_commit: crash.culprit_commit });
      }
    }
  }

  function onBisect(ev: Event) {
    const detail = (ev as CustomEvent).detail;
    const payload = detail as {
      status?: string;
      culprit_commit?: string | null;
      culprit_commit_msg?: string | null;
      culprit_file?: string | null;
      culprit_line?: number | null;
    };
    if (payload.status) {
      setBisectStatus(payload.status);
    }
    if (payload.culprit_commit) {
      setCulpritCommit(payload.culprit_commit);
      setCulpritMsg(payload.culprit_commit_msg ?? null);
      setCulpritFile(payload.culprit_file ?? null);
      setCulpritLine(payload.culprit_line ?? null);
      if (selected) {
        setSelected({ ...selected, culprit_commit: payload.culprit_commit });
      }
    }
    if (payload.status === "done" || payload.culprit_commit) {
      setBisecting(false);
    }
  }

  useEffect(() => {
    document.addEventListener("crash_discovered", onCrash);
    document.addEventListener("bisect_progress", onBisect);
    return () => {
      document.removeEventListener("crash_discovered", onCrash);
      document.removeEventListener("bisect_progress", onBisect);
    };
  }, [selected]);

  const exploitabilityTierColor: Record<string, string> = {
    EXPLOITABLE: "#ef4444",
    PROBABLY_EXPLOITABLE: "#f59e0b",
    DOS_ONLY: "#38bdf8",
    UNKNOWN: "#64748b",
  };

  return (
    <div className="flex h-full flex-col bg-slate-900 text-slate-100">
      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center gap-3 border-b border-slate-700 bg-slate-800/70 p-3">
        <div className="flex flex-wrap items-center gap-2">
          {severityPills.map((pill) => (
            <button
              key={pill}
              onClick={() => setSeverityFilter(pill)}
              className={
                "rounded-full px-3 py-1 text-xs font-semibold tracking-wide " +
                (severityFilter === pill
                  ? "text-white ring-1 ring-white/40"
                  : "bg-slate-700/60 text-slate-300 hover:bg-slate-600/60")
              }
              style={
                severityFilter === pill && pill !== "ALL"
                  ? { backgroundColor: severityColor(pill) }
                  : undefined
              }
            >
              {pill}
            </button>
          ))}
        </div>

        <button
          onClick={() => setSecurityOnly((v) => !v)}
          className={
            "rounded border px-3 py-1 text-xs font-medium " +
            (securityOnly
              ? "border-crimson bg-red-950/40 text-red-200"
              : "border-slate-600 bg-slate-700/40 text-slate-300")
          }
          style={{
            borderColor: securityOnly ? CRIMSON : undefined,
          }}
        >
          Security Impact Only
        </button>

        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search signature / error / frame…"
          className="w-72 rounded border border-slate-600 bg-slate-950/60 px-3 py-1 text-sm text-slate-100 placeholder-slate-500 focus:border-red-500 focus:outline-none"
        />

        <button
          onClick={loadCrashes}
          disabled={loading}
          className="rounded bg-slate-700/60 px-3 py-1 text-sm text-slate-200 hover:bg-slate-600/60 disabled:opacity-50"
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      {/* Panes */}
      <div className="flex min-h-0 flex-1 flex-col gap-3 p-3 lg:flex-row">
        {/* Left Pane — Deduped Crash Matrix */}
        <div className="flex min-h-0 flex-1 flex-col rounded border border-slate-700 bg-slate-800/40">
          <div className="flex items-center justify-between border-b border-slate-700 px-3 py-2">
            <span className="text-sm font-semibold text-slate-200">
              Deduped Crash Matrix
            </span>
            <span className="text-xs text-slate-400">
              {filteredCrashes.length} of {crashes.length}
            </span>
          </div>
          <div className="min-h-0 flex-1 overflow-auto">
            {loading && crashes.length === 0 && (
              <div className="py-10 text-center text-slate-500">
                Loading crashes…
              </div>
            )}
            {error && crashes.length === 0 && (
              <div className="p-3 text-sm text-red-300">{error}</div>
            )}
            {!loading && !error && filteredCrashes.length === 0 && (
              <div className="py-10 text-center text-slate-500">
                No crashes match your filters.
              </div>
            )}
            <table className="w-full border-collapse text-left text-xs">
              <thead className="sticky top-0 bg-slate-800/95 text-slate-400">
                <tr>
                  <th className="px-3 py-2 font-medium">Signature</th>
                  <th className="px-3 py-2 font-medium">Severity</th>
                  <th className="px-3 py-2 font-medium">FalseCG</th>
                  <th className="px-3 py-2 font-medium">Error Kind</th>
                  <th className="px-3 py-2 font-medium">Top Frame</th>
                  <th className="px-3 py-2 text-right font-medium">Count</th>
                  <th className="px-3 py-2 text-right font-medium">Repro %</th>
                  <th className="px-3 py-2 font-medium">Culprit</th>
                </tr>
              </thead>
              <tbody>
                {filteredCrashes.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => selectCrash(c)}
                    className={
                      "border-b border-slate-800/60 cursor-pointer " +
                      (selected?.id === c.id
                        ? "bg-red-950/30"
                        : "hover:bg-slate-700/30")
                    }
                  >
                    <td className="px-3 py-2">
                      <span className="truncate font-mono text-slate-200">
                        {truncateSignature(c.signature)}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className="rounded px-2 py-0.5 text-xs font-semibold text-white"
                        style={{ backgroundColor: severityColor(c.severity) }}
                      >
                        {c.severity}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className="rounded px-2 py-0.5 text-xs font-semibold text-white"
                        style={{ backgroundColor: falseRiskColor(c.false_crash_risk) }}
                      >
                        {c.false_crash_risk}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-400">
                      <span className="truncate block max-w-[140px]">
                        {c.error_kind}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-400">
                      <span className="truncate block max-w-[160px]">
                        {c.top_frame}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-right text-slate-300">
                      {c.count}
                    </td>
                    <td className="px-3 py-2 text-right text-slate-300">
                      {formatPct(c.reproducibility_pct)}
                    </td>
                    <td className="px-3 py-2">
                      {c.culprit_commit ? (
                        <span className="rounded bg-slate-700/70 px-1.5 py-0.5 font-mono text-xs text-slate-200">
                          {shortSha(c.culprit_commit)}
                        </span>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right Pane — Selected Crash Forensic Inspector */}
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto lg:w-1/2">
          {!selected ? (
            <div className="flex flex-1 items-center justify-center rounded border border-dashed border-slate-700 text-slate-500">
              Select a crash to open the forensic inspector.
            </div>
          ) : (
            <>
              {/* Action Bar */}
              <div className="flex flex-wrap items-center gap-2 rounded border border-slate-700 bg-slate-800/40 p-3">
                <button
                  onClick={handleReplay}
                  disabled={isReplay}
                  className="rounded bg-red-700 px-3 py-1.5 text-sm font-semibold text-white hover:bg-red-600 disabled:opacity-50"
                >
                  Replay (5× bwrap)
                </button>
                <button
                  onClick={handleMinimize}
                  disabled={isReplay}
                  className="rounded bg-slate-700 px-3 py-1.5 text-sm font-semibold text-slate-100 hover:bg-slate-600 disabled:opacity-50"
                >
                  Minimize Crasher
                </button>
                <button
                  onClick={handleBisect}
                  disabled={bisecting || isReplay}
                  className="rounded bg-slate-700 px-3 py-1.5 text-sm font-semibold text-slate-100 hover:bg-slate-600 disabled:opacity-50"
                >
                  {bisecting ? "Bisecting…" : "Git Regression Bisect"}
                </button>
                <button
                  onClick={handleTriage}
                  disabled={triaging || isReplay}
                  className="rounded bg-amber-600/90 px-3 py-1.5 text-sm font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
                >
                  {triaging ? "Triaging…" : "False-Crash Triage"}
                </button>
                <button
                  onClick={handleFetchAdvisory}
                  disabled={loadingAdvisory || isReplay}
                  className="rounded bg-violet-700 px-3 py-1.5 text-sm font-semibold text-white hover:bg-violet-600 disabled:opacity-50"
                >
                  {loadingAdvisory ? "Scoring…" : "Security Advisory"}
                </button>
                <button
                  onClick={handleAnalyzeRootCause}
                  disabled={rootCauseLoading || isReplay}
                  className="rounded bg-cyan-700 px-3 py-1.5 text-sm font-semibold text-white hover:bg-cyan-600 disabled:opacity-50"
                >
                  {rootCauseLoading ? "Analyzing…" : "Root-Cause & Diff"}
                </button>
                <button
                  onClick={handleExportSarif}
                  className="rounded bg-slate-700 px-3 py-1.5 text-sm font-semibold text-slate-100 hover:bg-slate-600"
                >
                  Export SARIF 2.1.0
                </button>
                <button
                  onClick={handleDownloadRaw}
                  className="rounded border border-slate-600 px-3 py-1.5 text-sm font-semibold text-slate-200 hover:bg-slate-700/60"
                >
                  Download Raw
                </button>
              </div>

              {/* Selected Crash Header */}
              <div className="rounded border border-slate-700 bg-slate-800/40 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className="rounded px-2 py-0.5 text-xs font-semibold text-white"
                    style={{ backgroundColor: severityColor(selected.severity) }}
                  >
                    {selected.severity}
                  </span>
                  <span className="font-mono text-sm text-slate-100">
                    {selected.signature}
                  </span>
                </div>
                <div className="mt-2 grid grid-cols-2 gap-2 text-xs text-slate-400 sm:grid-cols-4">
                  <div>
                    <span className="block text-slate-500">Error Kind</span>
                    <span className="font-mono text-slate-200">
                      {selected.error_kind}
                    </span>
                  </div>
                  <div>
                    <span className="block text-slate-500">Reproducibility</span>
                    <span className="text-slate-200">
                      {formatPct(selected.reproducibility_pct)}
                    </span>
                  </div>
                  <div>
                    <span className="block text-slate-500">Count</span>
                    <span className="text-slate-200">{selected.count}</span>
                  </div>
                  <div>
                    <span className="block text-slate-500">FalseCG</span>
                    <span
                      className="font-semibold"
                      style={{ color: falseRiskColor(selected.false_crash_risk) }}
                    >
                      {selected.false_crash_risk}
                    </span>
                  </div>
                </div>
              </div>

              {/* Forensic Triage Verdict */}
              {triage && (
                <div className="rounded border border-amber-700/60 bg-slate-950/80 p-3">
                  <div className="mb-2 text-sm font-semibold text-amber-200">
                    Forensic Triage Verdict
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className="rounded px-2 py-0.5 text-xs font-semibold text-white"
                      style={{ backgroundColor: falseRiskColor(triage.verdict) }}
                    >
                      {triage.verdict}
                    </span>
                    <span className="text-xs text-slate-400">
                      False-Crash Score:{" "}
                      <span className="font-mono text-slate-200">
                        {triage.false_crash_score}
                      </span>
                    </span>
                    <span className="text-xs text-slate-400">
                      Confidence:{" "}
                      <span className="font-mono text-slate-200">
                        {triage.confidence}
                      </span>
                    </span>
                  </div>
                  {triage.top_frame && (
                    <div className="mt-2 text-xs text-slate-400">
                      <span className="text-slate-500">Top Frame:</span>{" "}
                      <span className="font-mono text-slate-200">
                        {triage.top_frame}
                      </span>
                    </div>
                  )}
                  {triage.suggested_harness_guards &&
                    triage.suggested_harness_guards.length > 0 && (
                      <div className="mt-2">
                        <span className="block text-xs text-slate-500">
                          Suggested Harness Guards
                        </span>
                        <ul className="mt-1 list-disc pl-4 text-xs text-slate-300">
                          {triage.suggested_harness_guards.map((guard, i) => (
                            <li key={i}>{guard}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                </div>
              )}

              {/* Security Advisory & Exploitability Panel */}
              {advisory && (
                <div className="rounded border border-violet-700/60 bg-slate-950/80 p-3">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-violet-200">
                        Security Advisory &amp; Exploitability
                      </span>
                      <span
                        className="rounded px-2 py-0.5 text-xs font-bold tracking-wide text-white"
                        style={{
                          backgroundColor:
                            exploitabilityTierColor[advisory.exploitability] ??
                            "#64748b",
                        }}
                      >
                        EXPLOITABILITY: {advisory.exploitability}
                      </span>
                      <span className="rounded bg-slate-700 px-2 py-0.5 text-xs font-mono text-slate-200">
                        CWE {advisory.cwe_id} — {advisory.cwe_title}
                      </span>
                      <span className="rounded bg-sky-700/80 px-2 py-0.5 text-xs font-semibold text-white">
                        CVSS {advisory.cvss_estimate.toFixed(1)}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      {copiedAdvisory && (
                        <span className="text-xs text-emerald-300">
                          Copied!
                        </span>
                      )}
                      <button
                        onClick={handleCopyAdvisory}
                        className="rounded border border-slate-600 px-2 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700/60"
                      >
                        Copy Markdown
                      </button>
                    </div>
                  </div>

                  {advisory.rationale && (
                    <div className="mt-2 text-xs text-slate-300">
                      <span className="block text-slate-500">Rationale</span>
                      <div className="mt-1 whitespace-pre-wrap text-slate-200">
                        {advisory.rationale}
                      </div>
                    </div>
                  )}

                  {advisory.remediation_steps &&
                    advisory.remediation_steps.length > 0 && (
                      <div className="mt-2">
                        <span className="block text-xs text-slate-500">
                          Remediation Steps
                        </span>
                        <ul className="mt-1 list-disc pl-4 text-xs text-slate-300">
                          {advisory.remediation_steps.map((step, i) => (
                            <li key={i}>{step}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                  <div className="mt-3">
                    <span className="block text-xs text-slate-500">
                      Advisory Markdown
                    </span>
                    <pre className="mt-1 max-h-64 overflow-auto rounded border border-slate-700 bg-slate-950/80 p-3 font-mono text-xs text-slate-300">
                      {advisory.advisory_markdown}
                    </pre>
                  </div>
                </div>
              )}

              {/* Root-Cause & Surgical Patch Hint */}
              {rootCause && (
                <div className="rounded border border-cyan-700/60 bg-slate-950/80 p-3">
                  <div className="mb-2 flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-cyan-200">
                      Root-Cause &amp; Surgical Patch Hint
                    </span>
                    <span className="rounded bg-cyan-700/80 px-2 py-0.5 text-xs font-semibold text-white">
                      {rootCause.category}
                    </span>
                    <span className="rounded bg-slate-700 px-2 py-0.5 text-xs font-mono text-slate-200">
                      CWE {rootCause.cwe_id}
                    </span>
                    <span className="rounded bg-emerald-700/80 px-2 py-0.5 text-xs font-semibold text-white">
                      {Math.round(rootCause.confidence * 100)}%
                    </span>
                    {rootCause.crash_file && (
                      <span className="rounded bg-slate-700/70 px-2 py-0.5 font-mono text-xs text-slate-200">
                        {rootCause.crash_file}:{rootCause.crash_line ?? "?"}
                      </span>
                    )}
                  </div>

                  {rootCause.explanation && (
                    <div className="mt-2 text-xs text-slate-300">
                      <span className="block text-slate-500">Explanation</span>
                      <div className="mt-1 whitespace-pre-wrap text-slate-200">
                        {rootCause.explanation}
                      </div>
                    </div>
                  )}

                  {rootCause.suggested_guard && (
                    <div className="mt-2">
                      <span className="block text-xs text-slate-500">
                        Suggested Guard
                      </span>
                      <pre className="mt-1 max-h-48 overflow-auto rounded border border-slate-700 bg-slate-950/80 p-3 font-mono text-xs text-slate-300">
                        {rootCause.suggested_guard}
                      </pre>
                    </div>
                  )}

                  {rootCause.unified_diff_hint && rootCause.unified_diff_hint.length > 0 && (
                    <div className="mt-3">
                      <div className="flex items-center justify-between">
                        <span className="block text-xs text-slate-500">
                          Unified Diff Hint
                        </span>
                        <div className="flex items-center gap-2">
                          {copiedDiff && (
                            <span className="text-xs text-emerald-300">
                              Copied!
                            </span>
                          )}
                          <button
                            onClick={handleCopyDiff}
                            className="rounded border border-slate-600 px-2 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700/60"
                          >
                            Copy Patch Diff
                          </button>
                        </div>
                      </div>
                      <pre className="mt-1 max-h-64 overflow-auto rounded border border-slate-700 bg-slate-950/80 p-3 font-mono text-xs text-slate-300">
                        {rootCause.unified_diff_hint}
                      </pre>
                    </div>
                  )}
                </div>
              )}
              {rootCauseError && (
                <div className="rounded border border-amber-700/60 bg-amber-950/30 p-3">
                  <div className="text-sm font-semibold text-amber-200">
                    Root-Cause Analysis Failed
                  </div>
                  <div className="mt-1 text-xs text-amber-300">
                    {rootCauseError}
                  </div>
                </div>
              )}

              {/* Replay Report */}
              {replay && (
                <div className="rounded border border-emerald-700/60 bg-emerald-950/30 p-3">
                  <div className="mb-2 text-sm font-semibold text-emerald-200">
                    Replay Report
                  </div>
                  <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                    <div>
                      <span className="block text-emerald-400/70">Reproduced</span>
                      <span className="text-lg font-bold text-emerald-100">
                        {replay.reproduced}/{replay.total}
                      </span>
                    </div>
                    <div>
                      <span className="block text-emerald-400/70">Rate</span>
                      <span
                        className="text-lg font-bold"
                        style={{
                          color:
                            ((replay.reproduced / (replay.total || 1)) * 100) >= 100
                              ? "#10b981"
                              : "#f59e0b",
                        }}
                      >
                        {formatPct(
                          (replay.reproduced / (replay.total || 1)) * 100
                        )}
                      </span>
                    </div>
                    <div>
                      <span className="block text-emerald-400/70">Cov Gained</span>
                      <span className="text-slate-100">
                        {replay.coverage_gained}
                      </span>
                    </div>
                    <div>
                      <span className="block text-emerald-400/70">Crashes</span>
                      <span className="text-slate-100">
                        {replay.crashes_found}
                      </span>
                    </div>
                  </div>
                </div>
              )}

              {/* Minimize Report */}
              {minimize && (
                <div className="rounded border border-slate-700 bg-slate-800/40 p-3">
                  <div className="mb-2 text-sm font-semibold text-slate-200">
                    Minimization
                  </div>
                  <div className="flex items-center gap-3 text-sm">
                    <span className="text-slate-300">
                      {formatBytes(minimize.original_bytes)}
                    </span>
                    <span className="text-slate-500">→</span>
                    <span className="font-bold text-emerald-300">
                      {formatBytes(minimize.minimized_bytes)}
                    </span>
                    <span className="rounded bg-slate-700/70 px-2 py-0.5 text-xs text-slate-200">
                      {minimize.still_crashes ? "still crashes" : "no longer crashes"}
                    </span>
                  </div>
                </div>
              )}

              {/* Culprit Commit Card */}
              {culpritCommit && (
                <div
                  className="rounded border p-3"
                  style={{
                    borderColor: CRIMSON,
                    backgroundColor: "rgba(255,30,56,0.08)",
                  }}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="text-sm font-bold tracking-wide text-white"
                      style={{ color: CRIMSON }}
                    >
                      CULPRIT COMMIT
                    </span>
                    {bisecting && (
                      <span className="text-xs text-slate-400">
                        {bisectStatus ?? "Bisecting…"}
                      </span>
                    )}
                  </div>
                  <div className="mt-2 font-mono text-sm text-slate-100">
                    {culpritCommit}
                  </div>
                  {culpritMsg && (
                    <div className="mt-1 max-w-xl truncate text-xs text-slate-400">
                      {culpritMsg}
                    </div>
                  )}
                  {culpritFile && (
                    <div className="mt-1 font-mono text-xs text-slate-300">
                      {culpritFile}
                      {culpritLine != null ? `:${culpritLine}` : ""}
                    </div>
                  )}
                </div>
              )}

              {/* Hex / ASCII Payload Viewer */}
              <HexViewer
                rows={hexRows}
                hoveredByte={hoveredByte}
                onHoverByte={setHoveredByte}
                totalBytes={hexTotalBytes}
              />

              {/* Stack Trace Panel */}
              <StackTrace trace={record?.stack_trace ?? ""} />
            </>
          )}
        </div>
      </div>
    </div>
  );
}
