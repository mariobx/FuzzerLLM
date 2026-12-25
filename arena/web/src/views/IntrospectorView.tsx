import React, { useEffect, useMemo, useRef, useState } from "react";
import EChartBox from "../components/EChartBox";
import { fetchCoverage, refreshCoverage } from "../lib/api";
import type {
  BlockerHotspot,
  FileCoverageOverlay,
  FileCoverageSummary,
  TargetCoverageReport,
  TargetSpec,
} from "../types/protocol";
import type * as echarts from "echarts";

const CRIMSON = "#ff1e38";
const EMERALD = "#10b981";
const MUTED = "#24242f";
const DIM = "#525263";
const OBSIDIAN = "#16161f";

function escHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatHits(count: number): string {
  if (count === 0) return "0";
  if (count < 1000) return String(count);
  if (count < 1000000) {
    const scaled = count / 1000;
    return (Math.round(scaled * 10) / 10).toFixed(1).replace(/\.0$/, "") + "K";
  }
  return (Math.round(count / 1000000) * 10) / 10 + "M";
}

function formatPct(value: number): string {
  if (!Number.isFinite(value)) return "0.0";
  return value.toFixed(1);
}

function basename(path: string): string {
  if (!path) return "";
  const trimmed = path.trim();
  const slash = trimmed.lastIndexOf("/");
  return slash >= 0 ? trimmed.slice(slash + 1) : trimmed;
}

interface LineRow {
  line: number;
  coverage: number;
  isCovered: boolean;
  blocker: BlockerHotspot | null;
  text: string;
}

function buildRows(
  overlay: FileCoverageOverlay | undefined,
  blockers: BlockerHotspot[]
): LineRow[] {
  const byLine = new Map<number, BlockerHotspot>();
  for (const b of blockers) {
    const bLine = b.line ?? b.start_line ?? 0;
    byLine.set(bLine, b);
  }

  const lines: LineRow[] = [];
  if (overlay && Array.isArray(overlay.lines)) {
    for (const l of overlay.lines) {
      const hits =
        typeof l.hits === "number" ? l.hits : l.is_covered ? 1 : 0;
      const isCovered =
        typeof l.is_covered === "boolean" ? l.is_covered : hits > 0;
      lines.push({
        line: l.line,
        coverage: hits,
        isCovered,
        blocker: byLine.get(l.line) ?? null,
        text: "",
      });
    }
  }

  if (lines.length === 0) {
    for (let i = 1; i <= 40; i += 1) {
      lines.push({
        line: i,
        coverage: 0,
        isCovered: false,
        blocker: byLine.get(i) ?? null,
        text: "",
      });
    }
  }

  return lines;
}

interface HeatStyle {
  gutter: string;
  tint: string;
  text: string;
}

function heatStyle(blocker: BlockerHotspot | null, isCovered: boolean): HeatStyle {
  if (blocker) {
    return {
      gutter: CRIMSON,
      tint: "rgba(255,30,56,0.16)",
      text: CRIMSON,
    };
  }
  if (isCovered) {
    return {
      gutter: EMERALD,
      tint: "rgba(16,185,129,0.08)",
      text: "#e6e6ee",
    };
  }
  return {
    gutter: MUTED,
    tint: "transparent",
    text: DIM,
  };
}

export interface IntrospectorViewProps {
  targets: TargetSpec[];
  isReplay: boolean;
  onBoostBlocker: (targetId: string, blocker: BlockerHotspot) => void;
}

const IntrospectorView: React.FC<IntrospectorViewProps> = ({
  targets,
  isReplay,
  onBoostBlocker,
}) => {
  const [selectedTargetId, setSelectedTargetId] = useState<string>(
    targets.length > 0 ? targets[0].target_id : ""
  );
  const [report, setReport] = useState<TargetCoverageReport | null>(null);
  const [loading, setLoading] = useState<boolean>(targets.length > 0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<boolean>(false);

  const [selectedFile, setSelectedFile] = useState<string>("");
  const [selectedLine, setSelectedLine] = useState<number | null>(null);

  const fileRef = useRef<HTMLDivElement | null>(null);
  const lineRef = useRef<HTMLDivElement | null>(null);

  const sortedFiles = useMemo(() => {
    if (!report) return [] as FileCoverageSummary[];
    return [...report.files].sort((a, b) => {
      if (b.blocker_count !== a.blocker_count) {
        return b.blocker_count - a.blocker_count;
      }
      return a.coverage_pct - b.coverage_pct;
    });
  }, [report]);

  const selectedFileSummary = useMemo(() => {
    if (!report) return undefined;
    return report.files.find((f) => f.file === selectedFile);
  }, [report, selectedFile]);

  const selectedBlockers = useMemo(() => {
    if (!report) return [];
    return report.blockers.filter((b) => b.file === selectedFile);
  }, [report, selectedFile]);

  const overlay = useMemo<FileCoverageOverlay | undefined>(() => {
    if (!report) return undefined;
    const found = report.files.find((f) => f.file === selectedFile);
    if (!found) return undefined;
    return {
      file: selectedFile,
      lines: found.lines ?? [],
    };
  }, [report, selectedFile]);

  const rows = useMemo<LineRow[]>(
    () => buildRows(overlay, selectedBlockers),
    [overlay, selectedBlockers]
  );

  const chartOption = useMemo<echarts.EChartsOption>(() => {
    if (!report) {
      return {
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
        legend: { data: ["Executable", "Covered", "Blockers"], top: 4, right: 8, textStyle: { color: "#b6b6c4" } },
        grid: { left: 48, right: 24, top: 40, bottom: 24 },
        xAxis: {
          type: "value",
          axisLine: { lineStyle: { color: MUTED } },
          axisLabel: { color: DIM },
          splitLine: { lineStyle: { color: "rgba(255,255,255,0.05)" } },
        },
        yAxis: {
          type: "category",
          data: [],
          axisLine: { lineStyle: { color: MUTED } },
          axisLabel: { color: DIM, inside: false },
        },
        series: [
          { name: "Executable", type: "bar", barWidth: 12, itemStyle: { color: OBSIDIAN, borderColor: MUTED, borderRadius: 2 } },
          { name: "Covered", type: "bar", barWidth: 12, itemStyle: { color: EMERALD, borderRadius: 2 } },
          { name: "Blockers", type: "bar", barWidth: 12, itemStyle: { color: CRIMSON, borderRadius: 2 } },
        ],
      };
    }

    const files = [...report.files].sort((a, b) => b.blocker_count - a.blocker_count).slice(0, 12);
    return {
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        formatter: (params: unknown) => {
          if (!Array.isArray(params)) return "";
          const name = escHtml((params[0] as { name?: string }).name ?? "");
          const parts = (params as Array<{ seriesName?: string; value?: number; color?: string }>)
            .map(
              (p) =>
                `<span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${escHtml(String(p.color ?? ""))};margin-right:6px"></span>${escHtml(String(p.seriesName ?? ""))}: ${p.value}`
            )
            .join("");
          return `<div style="font-weight:600;margin-bottom:4px">${name}</div>${parts}`;
        },
      },
      legend: {
        data: ["Executable", "Covered", "Blockers"],
        top: 4,
        right: 8,
        textStyle: { color: "#b6b6c4" },
      },
      grid: { left: 48, right: 24, top: 40, bottom: 24 },
      xAxis: {
        type: "value",
        axisLine: { lineStyle: { color: MUTED } },
        axisLabel: { color: DIM },
        splitLine: { lineStyle: { color: "rgba(255,255,255,0.05)" } },
      },
      yAxis: {
        type: "category",
        data: files.map((f) => basename(f.file)),
        axisLine: { lineStyle: { color: MUTED } },
        axisLabel: { color: DIM, inside: false },
      },
      series: [
        {
          name: "Executable",
          type: "bar",
          barWidth: 12,
          data: files.map((f) => f.executable_lines),
          itemStyle: { color: OBSIDIAN, borderColor: MUTED, borderRadius: 2 },
        },
        {
          name: "Covered",
          type: "bar",
          barWidth: 12,
          data: files.map((f) => f.covered_lines),
          itemStyle: { color: EMERALD, borderRadius: 2 },
        },
        {
          name: "Blockers",
          type: "bar",
          barWidth: 12,
          data: files.map((f) => f.blocker_count),
          itemStyle: { color: CRIMSON, borderRadius: 2 },
        },
      ],
    };
  }, [report]);

  const refresh = (targetId: string) => {
    setLoading(true);
    setError(null);
    fetchCoverage(targetId)
      .then((data) => {
        setReport(data);
        if (data.files.length > 0) {
          setSelectedFile(data.files[0].file);
        }
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Failed to load coverage");
      })
      .finally(() => {
        setLoading(false);
        setBusy(false);
      });
  };

  useEffect(() => {
    if (targets.length === 0) {
      setReport(null);
      setLoading(false);
      return;
    }
    if (!targets.some((t) => t.target_id === selectedTargetId)) {
      setSelectedTargetId(targets[0].target_id);
    }
  }, [targets, selectedTargetId]);

  useEffect(() => {
    if (targets.length === 0) return;
    refresh(selectedTargetId);
  }, [selectedTargetId]);

  const handleRefresh = () => {
    if (isReplay) return;
    setBusy(true);
    refreshCoverage(selectedTargetId)
      .then(setReport)
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Refresh failed");
      })
      .finally(() => {
        setBusy(false);
      });
  };

  const handleFileSelect = (file: string) => {
    setSelectedFile(file);
    setSelectedLine(null);
  };

  const handleLineClick = (line: number) => {
    setSelectedLine(line);
  };

  const handleBoost = (blocker: BlockerHotspot) => {
    onBoostBlocker(selectedTargetId, blocker);
  };

  const scrollToBlocker = (blocker: BlockerHotspot) => {
    setSelectedFile(blocker.file);
    setSelectedLine(blocker.line ?? blocker.start_line ?? null);
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        if (fileRef.current) {
          fileRef.current.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      });
    });
  };

  const kpis = useMemo(() => {
    if (!report) {
      return {
        staticReachable: 0,
        dynamicHit: 0,
        linePct: 0,
        blockers: 0,
      };
    }
    let staticReachable = 0;
    let dynamicHit = 0;
    for (const f of report.files) {
      staticReachable += f.executable_lines;
      dynamicHit += f.covered_lines;
    }
    const linePct =
      report.line_coverage_pct ?? report.total_coverage_pct ?? 0;
    return {
      staticReachable: report.static_reachable_functions ?? staticReachable,
      dynamicHit: report.dynamically_hit_functions ?? dynamicHit,
      linePct,
      blockers: report.blockers.length,
    };
  }, [report]);

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        background: OBSIDIAN,
        color: "#e6e6ee",
        fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 20,
          padding: "12px 20px",
          borderBottom: "1px solid rgba(255,255,255,0.08)",
          background: "rgba(255,255,255,0.02)",
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span
            style={{
              fontSize: 12,
              letterSpacing: 1.2,
              color: "#8a8a98",
              fontWeight: 600,
            }}
          >
            TARGET
          </span>
          <select
            value={selectedTargetId}
            onChange={(e) => setSelectedTargetId(e.target.value)}
            disabled={isReplay}
            style={{
              background: "#0d0d14",
              color: "#e6e6ee",
              border: "1px solid #2a2a35",
              borderRadius: 6,
              padding: "6px 10px",
              fontSize: 13,
              minWidth: 220,
            }}
          >
            {targets.map((t) => (
              <option key={t.target_id} value={t.target_id}>
                {t.target_id} · {t.language} · {t.engine}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          disabled={isReplay || busy}
          style={{
            background: isReplay || busy ? "#5a2028" : CRIMSON,
            color: "#fff",
            border: "none",
            borderRadius: 6,
            padding: "8px 16px",
            fontSize: 13,
            fontWeight: 700,
            cursor: isReplay || busy ? "not-allowed" : "pointer",
            letterSpacing: 0.3,
          }}
        >
          Refresh Coverage (bwrap)
        </button>

        <div style={{ display: "flex", gap: 24, flexWrap: "wrap" }}>
          {[
            { label: "STATIC REACHABLE FNS", value: kpis.staticReachable },
            { label: "DYNAMICALLY HIT FNS", value: kpis.dynamicHit },
            { label: "LINE COVERAGE %", value: `${formatPct(kpis.linePct)}` },
            {
              label: "ACTIVE FUZZ BLOCKERS",
              value: kpis.blockers,
              accent: true,
            },
          ].map((kpi) => (
            <div key={kpi.label}>
              <div
                style={{
                  fontSize: 10,
                  letterSpacing: 1,
                  color: "#8a8a98",
                  marginBottom: 3,
                }}
              >
                {kpi.label}
              </div>
              <div
                style={{
                  fontSize: 20,
                  fontWeight: 700,
                  color: kpi.accent ? CRIMSON : "#f0f0f6",
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {kpi.value}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div
        style={{
          flex: 1,
          display: "grid",
          gridTemplateColumns: "260px 1fr 360px",
          minHeight: 0,
        }}
      >
        <div
          style={{
            borderRight: "1px solid rgba(255,255,255,0.08)",
            overflow: "auto",
            background: "rgba(255,255,255,0.015)",
          }}
        >
          <div
            style={{
              padding: "10px 14px 6px",
              fontSize: 11,
              letterSpacing: 1,
              color: "#8a8a98",
              fontWeight: 600,
            }}
          >
            SOURCE FILES
          </div>
          {sortedFiles.map((f) => {
            const active = f.file === selectedFile;
            const pct = f.coverage_pct;
            return (
              <div
                key={f.file}
                onClick={() => handleFileSelect(f.file)}
                style={{
                  padding: "9px 14px",
                  borderBottom: "1px solid rgba(255,255,255,0.05)",
                  cursor: "pointer",
                  background: active ? "rgba(255,30,56,0.1)" : "transparent",
                  borderLeft: active ? `3px solid ${CRIMSON}` : "3px solid transparent",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <span
                    style={{
                      fontSize: 12.5,
                      color: "#d8d8e2",
                      fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {basename(f.file)}
                  </span>
                  {f.blocker_count > 0 && (
                    <span
                      style={{
                        fontSize: 10,
                        fontWeight: 700,
                        color: "#fff",
                        background: CRIMSON,
                        borderRadius: 10,
                        padding: "1px 6px",
                        minWidth: 18,
                        textAlign: "center",
                        flexShrink: 0,
                      }}
                    >
                      {f.blocker_count}
                    </span>
                  )}
                </div>
                <div
                  style={{
                    fontSize: 11,
                    color: DIM,
                    marginTop: 3,
                    fontVariantNumeric: "tabular-nums",
                  }}
                >
                  {f.covered_lines}/{f.executable_lines} lines · {formatPct(pct)}%
                </div>
                <div
                  style={{
                    marginTop: 5,
                    height: 4,
                    borderRadius: 2,
                    background: "#1c1c26",
                    overflow: "hidden",
                    display: "flex",
                  }}
                >
                  <div
                    style={{
                      width: `${Math.min(100, pct)}%`,
                      background: EMERALD,
                    }}
                  />
                  {f.blocker_count > 0 && (
                    <div
                      style={{
                        width: `${Math.min(40, f.blocker_count * 2)}%`,
                        background: CRIMSON,
                      }}
                    />
                  )}
                </div>
              </div>
            );
          })}
        </div>

        <div
          style={{
            borderRight: "1px solid rgba(255,255,255,0.08)",
            overflow: "auto",
            background: OBSIDIAN,
          }}
        >
          <div
            style={{
              padding: "8px 14px",
              borderBottom: "1px solid rgba(255,255,255,0.08)",
              position: "sticky",
              top: 0,
              background: OBSIDIAN,
              zIndex: 3,
            }}
          >
            <span style={{ fontSize: 11, color: "#8a8a98", letterSpacing: 1 }}>
              VIEWING
            </span>{" "}
            <span
              style={{
                fontSize: 13,
                color: "#f0f0f6",
                fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
              }}
            >
              {selectedFile || "—"}
            </span>
          </div>

          {loading && (
            <div style={{ padding: 40, textAlign: "center", color: DIM }}>
              Loading coverage…
            </div>
          )}
          {error && (
            <div
              style={{
                padding: 20,
                color: CRIMSON,
                fontSize: 13,
                fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
              }}
            >
              {error}
            </div>
          )}
          {!loading && !error && rows.length === 0 && (
            <div style={{ padding: 40, textAlign: "center", color: DIM }}>
              No source lines available for this file.
            </div>
          )}

          <div
            ref={fileRef}
            style={{
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: 12.5,
              lineHeight: 1.65,
            }}
          >
            {rows.map((row) => {
              const style = heatStyle(row.blocker, row.isCovered);
              const isBlockerLine = row.blocker !== null;
              const isLineSelected =
                selectedLine !== null && row.line === selectedLine;
              return (
                <div
                  key={row.line}
                  ref={isLineSelected ? lineRef : undefined}
                  onClick={() => handleLineClick(row.line)}
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    background: style.tint,
                    borderLeft: `4px solid ${style.gutter}`,
                    cursor: "pointer",
                    outline: isLineSelected
                      ? `1px dashed ${CRIMSON}`
                      : "1px solid transparent",
                    outlineOffset: -1,
                  }}
                >
                  <span
                    style={{
                      display: "inline-block",
                      width: 48,
                      flexShrink: 0,
                      textAlign: "right",
                      paddingRight: 12,
                      color: "#5a5a68",
                      userSelect: "none",
                    }}
                  >
                    {row.line}
                  </span>
                  <span
                    style={{
                      display: "inline-block",
                      width: 56,
                      flexShrink: 0,
                      textAlign: "right",
                      paddingRight: 12,
                      color: row.isCovered ? EMERALD : "#4a4a56",
                      fontVariantNumeric: "tabular-nums",
                    }}
                  >
                    {formatHits(row.coverage)}
                  </span>
                  <span
                    style={{
                      flex: 1,
                      color: style.text,
                      whiteSpace: "pre",
                    }}
                  >
                    {row.text || "/* coverage line */"}
                  </span>
                  {isBlockerLine && row.blocker && (
                    <span
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        flexShrink: 0,
                        marginLeft: 12,
                        fontSize: 10.5,
                        fontWeight: 700,
                        color: "#fff",
                        background: CRIMSON,
                        borderRadius: 10,
                        padding: "2px 8px",
                        letterSpacing: 0.3,
                      }}
                    >
                      [{row.blocker.coverage > 0 ? "BLOCK" : "COLD"}]
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        <div style={{ overflow: "auto", background: "rgba(255,255,255,0.015)" }}>
          <div
            style={{
              padding: "10px 16px 6px",
              fontSize: 11,
              letterSpacing: 1,
              color: "#8a8a98",
              fontWeight: 600,
            }}
          >
            REACHABILITY GAP
          </div>
          <div style={{ padding: "0 12px 8px" }}>
            <EChartBox option={chartOption} height={220} />
          </div>

          <div
            style={{
              padding: "10px 16px 6px",
              fontSize: 11,
              letterSpacing: 1,
              color: "#8a8a98",
              fontWeight: 600,
            }}
          >
            FUZZ BLOCKERS · {selectedFileSummary ? basename(selectedFileSummary.file) : "—"}
          </div>

          {selectedFileSummary && (
            <div
              style={{
                margin: "0 12px 8px",
                padding: "8px 12px",
                borderRadius: 6,
                border: "1px solid rgba(255,30,56,0.25)",
                background: "rgba(255,30,56,0.06)",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
              }}
            >
              <span style={{ fontSize: 11, color: "#c9c9d5" }}>
                Blockers in file
              </span>
              <span
                style={{
                  fontSize: 16,
                  fontWeight: 700,
                  color: CRIMSON,
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {selectedFileSummary.blocker_count}
              </span>
            </div>
          )}

          {selectedBlockers.length === 0 && !loading && (
            <div style={{ padding: "12px 16px", color: DIM, fontSize: 12 }}>
              No blockers in this file.
            </div>
          )}

          {selectedBlockers.map((b, idx) => {
            const lineNo = b.line ?? b.start_line ?? 0;
            const kindLabel =
              b.blocker_kind ?? ((b.coverage ?? 0) > 0 ? "complex_branch" : "magic_bytes");
            const priority = b.priority_score ?? b.cost ?? 0;
            const desc = b.uncovered_descendants ?? b.coverage ?? 0;
            return (
              <div
                key={`${b.file}:${lineNo}:${idx}`}
                style={{
                  padding: "10px 16px",
                  borderBottom: "1px solid rgba(255,255,255,0.06)",
                  cursor: "pointer",
                }}
                onClick={() => scrollToBlocker(b)}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    marginBottom: 6,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span
                      style={{
                        fontSize: 10,
                        fontWeight: 700,
                        color: "#fff",
                        background: b.coverage > 0 ? "#5a3b2f" : "#3b2f5a",
                        borderRadius: 4,
                        padding: "2px 6px",
                        letterSpacing: 0.4,
                      }}
                    >
                      {kindLabel}
                    </span>
                    <span
                      style={{
                        fontSize: 10,
                        fontWeight: 700,
                        color: "#fff",
                        background: CRIMSON,
                        borderRadius: 4,
                        padding: "2px 6px",
                        letterSpacing: 0.4,
                      }}
                    >
                      UNREACHED
                    </span>
                  </div>
                  <span style={{ fontSize: 11, color: DIM, fontVariantNumeric: "tabular-nums" }}>
                    P:{priority} · Desc:{desc}
                  </span>
                </div>

                <div
                  style={{
                    fontSize: 12,
                    color: "#d8d8e2",
                    marginBottom: 4,
                    fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {b.file}:{lineNo}
                  {b.function_name ? ` (${b.function_name})` : ""}
                </div>

                <div
                  style={{
                    fontSize: 11,
                    color: "#9a9aa8",
                    marginBottom: 6,
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {kindLabel}
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleBoost(b);
                    }}
                    style={{
                      background: CRIMSON,
                      color: "#fff",
                      border: "none",
                      borderRadius: 5,
                      padding: "5px 10px",
                      fontSize: 11,
                      fontWeight: 700,
                      cursor: "pointer",
                    }}
                  >
                    ⚡ Boost This Blocker
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};

export default IntrospectorView;
