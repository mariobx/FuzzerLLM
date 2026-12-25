import React, { useEffect, useMemo, useState } from "react";
import type * as echarts from "echarts";
import UPlotChart from "../components/UPlotChart";
import EChartBox from "../components/EChartBox";
import { arenaWs } from "../lib/wsClient";
import { controlWorker, triggerAiBoost } from "../lib/api";
import type {
  AggregateTelemetry,
  AnomalyFlag,
  WorkerTelemetry,
} from "../types/protocol";

const OBSIDIAN = "#050507";
const CARD_BG = "#0b0b0f";
const CARD_BORDER = "#24242f";
const CRIMSON = "#ff1e38";
const CRIMSON_DARK = "#dc2626";
const CYAN = "#22d3ee";
const EMERALD = "#10b981";
const AMBER = "#f59e0b";
const VIOLET = "#a855f7";
const WHITE = "#f4f4f5";
const MUTE = "#8b8b9c";

const ANOMALY_LABEL: Record<string, string> = {
  plateau: "PLATEAU",
  oom_spike: "OOM_SPIKE",
  timeout_spike: "TIMEOUT_SPIKE",
  leak_detected: "LEAK_DETECTED",
  low_stability: "LOW_STABILITY",
  worker_crash_loop: "WORKER_CRASH_LOOP",
};

const ANOMALY_COLOR: Record<string, string> = {
  plateau: AMBER,
  oom_spike: CRIMSON,
  timeout_spike: CRIMSON,
  leak_detected: VIOLET,
  low_stability: AMBER,
  worker_crash_loop: CRIMSON,
};

const ENGINE_LABEL: Record<string, string> = {
  lib_fuzzer: "libFuzzer",
  afl_pp: "AFL++",
  atheris: "Atheris",
  go_fuzz: "go-fuzz",
  cargo_fuzz: "cargo-fuzz",
  jazzer_js: "Jazzer.js",
  kotlin_jazzer: "Jazzer",
  swift_lib_fuzzer: "SwiftFuzz",
};

const STATE_DOT: Record<string, string> = {
  starting: AMBER,
  running: EMERALD,
  paused: "#60a5fa",
  stopped: MUTE,
  crashed: CRIMSON,
  error: CRIMSON,
};

const fmtInt = (n: number): string =>
  Number.isFinite(n) ? n.toLocaleString("en-US") : "—";

const fmtDec = (n: number, d = 1): string =>
  Number.isFinite(n) ? n.toFixed(d) : "—";

const fmtSecs = (secs: number): string => {
  if (!Number.isFinite(secs) || secs < 0) return "0s";
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = Math.floor(secs % 60);
  const mm = String(m).padStart(2, "0");
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
};

interface CommandCenterState {
  aggregate: AggregateTelemetry | null;
  workers: WorkerTelemetry[];
  plateauMs: number;
}

const CommandCenter: React.FC<CommandCenterProps> = ({
  isReplay,
  memLimitMb,
  onNavigate,
  onOpenBoost,
}) => {
  const [state, setState] = useState<CommandCenterState>(() => ({
    aggregate: null,
    workers: [],
    plateauMs: 0,
  }));

  const [boosting, setBoosting] = useState(false);
  const [pausedWorkers, setPausedWorkers] = useState<Set<string>>(new Set());

  useEffect(() => {
    const unsub = arenaWs.onTelemetry(({ aggregate, workers }) => {
      setState((prev) => {
        const plateau = aggregate?.plateau_secs ?? 0;
        const now = Date.now();
        const plateauMs =
          prev.aggregate && plateau > 0
            ? Math.max(now - prev.plateauMs, plateau * 1000)
            : plateau > 0
            ? now
            : 0;
        return { aggregate, workers, plateauMs };
      });
    });
    return () => {
      unsub();
    };
  }, []);

  const aggregate = state.aggregate;
  const workers = state.workers;

  const plateauActive = useMemo(() => {
    if (!aggregate) return false;
    return aggregate.plateau_secs >= 30 || aggregate.anomalies.some((a) => a.kind === "plateau");
  }, [aggregate]);

  const uniqueCrashes = aggregate?.unique_crashes ?? 0;
  const stability = aggregate?.stability_pct ?? 0;
  const hasAnomalies = (aggregate?.anomalies ?? []).length > 0;

  const handleBoost = () => {
    if (boosting) return;
    setBoosting(true);
    const targetId = workers[0]?.target_id ?? "campaign";
    triggerAiBoost(targetId, "evolve")
      .catch(() => undefined)
      .finally(() => {
        onOpenBoost(targetId);
        setTimeout(() => setBoosting(false), 1200);
      });
  };

  const handleWorkerControl = (workerId: string, action: "pause" | "resume" | "kill") => {
    if (isReplay) return;
    controlWorker(workerId, action).catch(() => undefined);
    if (action === "pause") {
      setPausedWorkers((prev) => new Set(prev).add(workerId));
    } else if (action === "resume") {
      setPausedWorkers((prev) => {
        const next = new Set(prev);
        next.delete(workerId);
        return next;
      });
    }
  };

  const anomalyPills = useMemo(() => {
    if (!aggregate) return [] as AnomalyFlag[];
    return aggregate.anomalies;
  }, [aggregate]);

  const barOption = useMemo<echarts.EChartsOption>(() => {
    const rows = workers
      .slice()
      .sort((a, b) => b.execs_per_sec - a.execs_per_sec)
      .slice(0, 14);
    return {
      grid: { left: 8, right: 16, top: 10, bottom: 10, containLabel: false },
      xAxis: {
        type: "value" as const,
        axisLine: { show: false },
        axisTick: { show: false },
        splitLine: { show: false },
        axisLabel: {
          color: "#8b8b9c",
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          fontSize: 10,
          formatter: (v: number) => Math.round(v).toString(),
        },
      },
      yAxis: {
        type: "category" as const,
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: {
          color: "#c9c9d4",
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          fontSize: 10,
          formatter: (value: string) => {
            const parts = value.split("|");
            return parts.length > 1 ? parts[1] : parts[0];
          },
        },
        data: rows.map((w) => `${w.worker_id}|${w.engine.slice(0, 4)}`),
      },
      series: [
        {
          type: "bar" as const,
          data: rows.map((w) => ({
            value: w.execs_per_sec,
            itemStyle: {
              color: w.state === "paused" ? AMBER : CRIMSON,
              borderRadius: [0, 3, 3, 0],
            },
          })),
          barWidth: "55%",
          label: {
            show: true,
            position: "right" as const,
            color: "#c9c9d4",
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
            fontSize: 10,
            formatter: (p: unknown) => {
              const v = (p as { value?: number })?.value;
              return typeof v === "number" ? String(Math.round(v)) : "";
            },
          },
        },
      ],
    };
  }, [workers]);

  return (
    <div
      style={{
        background: OBSIDIAN,
        minHeight: "100vh",
        color: WHITE,
        fontFamily:
          "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        padding: 20,
        boxSizing: "border-box",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: 16,
          gap: 16,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div
            style={{
              width: 10,
              height: 10,
              borderRadius: "50%",
              background: isReplay ? AMBER : CRIMSON,
              boxShadow: `0 0 10px ${isReplay ? AMBER : CRIMSON}`,
            }}
          />
          <div>
            <div style={{ fontSize: 15, fontWeight: 700, letterSpacing: 0.14 }}>
              CAMPAIGN COMMAND CENTER
            </div>
            <div style={{ fontSize: 10.5, color: MUTE, letterSpacing: 0.06 }}>
              {isReplay ? "REPLAY MODE" : "LIVE 60FPS"} · OBSIDIAN & CRIMSON
            </div>
          </div>
        </div>
        <div style={{ fontSize: 10.5, color: MUTE, fontVariantNumeric: "tabular-nums" }}>
          {aggregate ? fmtSecs((aggregate.total_execs ?? 0) / Math.max(aggregate.execs_per_sec, 1)) : "—"}
        </div>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(7, 1fr)",
          gap: 10,
          marginBottom: 14,
        }}
      >
        <KpiCard
          label="EXEC / S"
          value={fmtDec(aggregate?.execs_per_sec ?? 0, 0)}
          color={CYAN}
        />
        <KpiCard
          label="TOTAL EXECS"
          value={fmtInt(aggregate?.total_execs ?? 0)}
          color={WHITE}
        />
        <KpiCard
          label="COV EDGES"
          value={fmtInt(aggregate?.cov_edges ?? 0)}
          color={EMERALD}
        />
        <KpiCard
          label="FEATURES"
          value={fmtInt(aggregate?.features ?? 0)}
          color={AMBER}
        />
        <KpiCard
          label="CORPUS SEEDS"
          value={fmtInt(aggregate?.corpus_count ?? 0)}
          color={VIOLET}
        />
        <KpiCard
          label="STABILITY"
          value={`${fmtDec(stability, 0)}%`}
          color={
            stability >= 90
              ? EMERALD
              : stability >= 75
              ? AMBER
              : CRIMSON
          }
        />
        <KpiCard
          label="UNIQUE CRASHES"
          value={fmtInt(uniqueCrashes)}
          color={CRIMSON}
          pulse={uniqueCrashes > 0}
          onClick={() => onNavigate("crashes")}
          clickable
        />
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 10,
          marginBottom: 16,
          flexWrap: "wrap",
          background: CARD_BG,
          border: `1px solid ${CARD_BORDER}`,
          padding: 12,
          borderRadius: 8,
        }}
      >
        {hasAnomalies ? (
          anomalyPills.map((a, i) => (
            <span
              key={`${a.kind}-${a.ts_ms}-${i}`}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                fontSize: 10.5,
                fontWeight: 700,
                letterSpacing: 0.08,
                color: ANOMALY_COLOR[a.kind] ?? CRIMSON,
                background: `${ANOMALY_COLOR[a.kind] ?? CRIMSON}1a`,
                border: `1px solid ${ANOMALY_COLOR[a.kind] ?? CRIMSON}55`,
                borderRadius: 6,
                padding: "4px 8px",
              }}
            >
              <span
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: "50%",
                  background: ANOMALY_COLOR[a.kind] ?? CRIMSON,
                }}
              />
              {ANOMALY_LABEL[a.kind] ?? a.kind.toUpperCase()}
            </span>
          ))
        ) : (
          <span style={{ fontSize: 11, color: MUTE }}>ALL SYSTEMS NOMINAL</span>
        )}
        <div style={{ flex: 1 }} />
        {plateauActive && (
          <button
            type="button"
            onClick={handleBoost}
            disabled={boosting}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 8,
              fontSize: 12,
              fontWeight: 800,
              letterSpacing: 0.04,
              color: "#fff",
              background: boosting
                ? CRIMSON_DARK
                : `linear-gradient(135deg, ${CRIMSON}, ${CRIMSON_DARK})`,
              border: "none",
              borderRadius: 8,
              padding: "8px 16px",
              cursor: boosting ? "progress" : "pointer",
              boxShadow: `0 0 20px ${CRIMSON}88`,
              transition: "box-shadow 0.2s ease",
            }}
            onMouseEnter={(e) => {
              (e.currentTarget as HTMLButtonElement).style.boxShadow = `0 0 30px ${CRIMSON}cc`;
            }}
            onMouseLeave={(e) => {
              (e.currentTarget as HTMLButtonElement).style.boxShadow = `0 0 20px ${CRIMSON}88`;
            }}
          >
            <span style={{ fontSize: 14 }}>⚡</span>
            LAUNCH AI BOOST
          </button>
        )}
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(2, 1fr)",
          gap: 12,
          marginBottom: 16,
        }}
      >
        <UPlotChart
          title="Throughput"
          subtitle="exec / sec · locked 60fps"
          height={240}
          series={[{ label: "exec/s", stroke: CYAN }]}
          getData={() => {
            const d = arenaWs.aggregateRingData.toUPlotData(["ts", "execsPerSec"]);
            return [d[0], d[1]];
          }}
          subscribe={(onTick) => arenaWs.subscribeTelemetry(onTick)}
          yLabel="exec/s"
        />
        <UPlotChart
          title="Coverage Growth"
          subtitle="cov edges & ft features · dual Y"
          height={240}
          series={[
            { label: "cov edges", stroke: EMERALD, scale: "y" },
            { label: "features", stroke: AMBER, scale: "y2" },
          ]}
          getData={() => {
            const d = arenaWs.aggregateRingData.toUPlotData(["ts", "covEdges", "features"]);
            return [d[0], d[1], d[2]];
          }}
          subscribe={(onTick) => arenaWs.subscribeTelemetry(onTick)}
          yLabel="edges"
          rightYLabel="features"
        />
        <UPlotChart
          title="Corpus Growth"
          subtitle="seeds · locked 60fps"
          height={240}
          series={[{ label: "seeds", stroke: VIOLET }]}
          getData={() => {
            const d = arenaWs.aggregateRingData.toUPlotData(["ts", "corpusCount"]);
            return [d[0], d[1]];
          }}
          subscribe={(onTick) => arenaWs.subscribeTelemetry(onTick)}
          yLabel="seeds"
        />
        <UPlotChart
          title="Peak Worker RSS"
          subtitle="MiB · threshold line"
          height={240}
          series={[{ label: "rss", stroke: CRIMSON, width: 2 }]}
          getData={() => {
            const d = arenaWs.aggregateRingData.toUPlotData(["ts", "rssMb"]);
            return [d[0], d[1]];
          }}
          subscribe={(onTick) => arenaWs.subscribeTelemetry(onTick)}
          yLabel="MiB"
          thresholdY={memLimitMb}
          thresholdLabel={`limit ${memLimitMb}MiB`}
        />
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12 }}>
        <div
          style={{
            background: CARD_BG,
            border: `1px solid ${CARD_BORDER}`,
            borderRadius: 8,
            padding: 16,
            overflowX: "auto",
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: 12,
            }}
          >
            <div style={{ fontSize: 12, fontWeight: 700, letterSpacing: 0.1 }}>
              LIVE WORKER FLEET
            </div>
            <div style={{ fontSize: 10.5, color: MUTE }}>
              {workers.length} active · {workers.filter((w) => w.state === "running").length} running
            </div>
          </div>
          <table
            style={{
              width: "100%",
              borderCollapse: "collapse",
              fontSize: 10.5,
              minWidth: 760,
            }}
          >
            <thead>
              <tr style={{ color: MUTE, borderBottom: `1px solid ${CARD_BORDER}` }}>
                <th style={{ textAlign: "left", padding: "6px 8px", fontWeight: 600 }}>WORKER</th>
                <th style={{ textAlign: "left", padding: "6px 8px", fontWeight: 600 }}>HOST</th>
                <th style={{ textAlign: "left", padding: "6px 8px", fontWeight: 600 }}>TARGET</th>
                <th style={{ textAlign: "left", padding: "6px 8px", fontWeight: 600 }}>LANE</th>
                <th style={{ textAlign: "left", padding: "6px 8px", fontWeight: 600 }}>ENGINE</th>
                <th style={{ textAlign: "center", padding: "6px 8px", fontWeight: 600 }}>STATE</th>
                <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>EXEC/S</th>
                <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>COV</th>
                <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>FT</th>
                <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>CPU%</th>
                <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>RSS</th>
                <th style={{ textAlign: "center", padding: "6px 8px", fontWeight: 600 }}>OOM/TO/LEAK</th>
                <th style={{ textAlign: "center", padding: "6px 8px", fontWeight: 600 }}>CTRL</th>
              </tr>
            </thead>
            <tbody>
              {workers.length === 0 ? (
                <tr>
                  <td colSpan={13} style={{ padding: 24, textAlign: "center", color: MUTE }}>
                    NO ACTIVE WORKERS
                  </td>
                </tr>
              ) : (
                workers.map((w) => (
                  <tr
                    key={w.worker_id}
                    style={{
                      borderBottom: `1px solid ${CARD_BORDER}`,
                      opacity: w.state === "paused" ? 0.6 : 1,
                    }}
                  >
                    <td style={{ padding: "6px 8px", color: WHITE, fontVariantNumeric: "tabular-nums" }}>
                      {w.worker_id}
                    </td>
                    <td style={{ padding: "6px 8px", color: MUTE, fontVariantNumeric: "tabular-nums" }}>
                      {w.host_id}
                    </td>
                    <td style={{ padding: "6px 8px", color: MUTE, fontVariantNumeric: "tabular-nums" }}>
                      {w.target_id}
                    </td>
                    <td style={{ padding: "6px 8px", color: MUTE, fontVariantNumeric: "tabular-nums" }}>
                      {w.lane_id}
                    </td>
                    <td style={{ padding: "6px 8px" }}>
                      <span
                        style={{
                          fontSize: 9.5,
                          fontWeight: 600,
                          color: AMBER,
                          border: `1px solid ${AMBER}55`,
                          background: `${AMBER}1a`,
                          borderRadius: 4,
                          padding: "2px 5px",
                        }}
                      >
                        {ENGINE_LABEL[w.engine] ?? w.engine} · {w.language}
                      </span>
                    </td>
                    <td style={{ padding: "6px 8px", textAlign: "center" }}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                        <span
                          style={{
                            width: 7,
                            height: 7,
                            borderRadius: "50%",
                            background: STATE_DOT[w.state] ?? MUTE,
                            boxShadow: `0 0 6px ${STATE_DOT[w.state] ?? MUTE}`,
                          }}
                        />
                        {w.state}
                      </span>
                    </td>
                    <td style={{ padding: "6px 8px", textAlign: "right", color: CYAN, fontVariantNumeric: "tabular-nums" }}>
                      {fmtDec(w.execs_per_sec, 0)}
                    </td>
                    <td style={{ padding: "6px 8px", textAlign: "right", color: EMERALD, fontVariantNumeric: "tabular-nums" }}>
                      {fmtInt(w.cov_edges)}
                    </td>
                    <td style={{ padding: "6px 8px", textAlign: "right", color: AMBER, fontVariantNumeric: "tabular-nums" }}>
                      {fmtInt(w.features)}
                    </td>
                    <td style={{ padding: "6px 8px", textAlign: "right", fontVariantNumeric: "tabular-nums" }}>
                      {fmtDec(w.cpu_pct, 0)}
                    </td>
                    <td style={{ padding: "6px 8px", textAlign: "right", fontVariantNumeric: "tabular-nums" }}>
                      {fmtDec(w.rss_mb, 0)}
                    </td>
                    <td style={{ padding: "6px 8px", textAlign: "center", fontVariantNumeric: "tabular-nums" }}>
                      <span style={{ color: CRIMSON }}>{w.oom_count}</span>
                      /
                      <span style={{ color: AMBER }}>{w.timeout_count}</span>
                      /
                      <span style={{ color: VIOLET }}>{w.leak_count}</span>
                    </td>
                    <td style={{ padding: "6px 8px", textAlign: "center" }}>
                      <div style={{ display: "flex", gap: 4, justifyContent: "center" }}>
                        <MiniButton
                          label="P"
                          disabled={isReplay || w.state === "paused" || w.state === "stopped"}
                          active={pausedWorkers.has(w.worker_id)}
                          onClick={() =>
                            handleWorkerControl(w.worker_id, pausedWorkers.has(w.worker_id) ? "resume" : "pause")
                          }
                        />
                        <MiniButton
                          label="R"
                          disabled={isReplay || w.state !== "paused"}
                          onClick={() => handleWorkerControl(w.worker_id, "resume")}
                        />
                        <MiniButton
                          label="K"
                          disabled={isReplay}
                          danger
                          onClick={() => handleWorkerControl(w.worker_id, "kill")}
                        />
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div
          style={{
            background: CARD_BG,
            border: `1px solid ${CARD_BORDER}`,
            borderRadius: 8,
            padding: 16,
          }}
        >
          <div style={{ fontSize: 12, fontWeight: 700, letterSpacing: 0.1, marginBottom: 12 }}>
            EXEC/S BY LANE
          </div>
          <EChartBox option={barOption} height={240} />
        </div>
      </div>
    </div>
  );
};

interface KpiCardProps {
  label: string;
  value: string;
  color: string;
  pulse?: boolean;
  onClick?: () => void;
  clickable?: boolean;
}

const KpiCard: React.FC<KpiCardProps> = ({
  label,
  value,
  color,
  pulse,
  onClick,
  clickable,
}) => (
  <div
    onClick={clickable ? onClick : undefined}
    style={{
      background: CARD_BG,
      border: `1px solid ${clickable && pulse ? CRIMSON : CARD_BORDER}`,
      borderRadius: 8,
      padding: "12px 14px",
      cursor: clickable ? "pointer" : "default",
      boxShadow: pulse ? `0 0 18px ${CRIMSON}66` : "none",
      transition: "box-shadow 0.2s ease, border-color 0.2s ease",
    }}
  >
    <div style={{ fontSize: 9.5, fontWeight: 600, letterSpacing: 0.1, color: MUTE, marginBottom: 6 }}>
      {label}
    </div>
    <div
      style={{
        fontSize: 22,
        fontWeight: 800,
        color,
        fontVariantNumeric: "tabular-nums",
        lineHeight: 1,
        textShadow: pulse ? `0 0 12px ${color}` : "none",
      }}
    >
      {value}
    </div>
  </div>
);

interface MiniButtonProps {
  label: string;
  disabled?: boolean;
  active?: boolean;
  danger?: boolean;
  onClick?: () => void;
}

const MiniButton: React.FC<MiniButtonProps> = ({
  label,
  disabled,
  active,
  danger,
  onClick,
}) => (
  <button
    type="button"
    onClick={disabled ? undefined : onClick}
    disabled={disabled}
    title={disabled ? "Disabled in replay" : label === "P" ? "Pause" : label === "R" ? "Resume" : "Kill"}
    style={{
      fontSize: 9,
      fontWeight: 700,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
      minWidth: 22,
      height: 20,
      borderRadius: 5,
      border: danger
        ? `1px solid ${CRIMSON}`
        : active
        ? `1px solid ${AMBER}`
        : `1px solid ${CARD_BORDER}`,
      background: danger
        ? `${CRIMSON}22`
        : active
        ? `${AMBER}22`
        : "#0c0c12",
      color: danger
        ? CRIMSON
        : active
        ? AMBER
        : "#c9c9d4",
      cursor: disabled ? "not-allowed" : "pointer",
      opacity: disabled ? 0.4 : 1,
    }}
  >
    {label}
  </button>
);

export interface CommandCenterProps {
  isReplay: boolean;
  memLimitMb: number;
  onNavigate: (tab: string) => void;
  onOpenBoost: (targetId?: string) => void;
}

export default CommandCenter;
