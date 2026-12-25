import React, { useCallback, useEffect, useMemo, useState } from "react";
import { fetchCampaignDiff, fetchHistoryCampaigns } from "../lib/api";
import type { CampaignDiff, HistoryCampaign } from "../types/protocol";
import EChartBox from "../components/EChartBox";

export interface CompareViewProps {
  currentCampaignId?: string | null;
}

type EChartOption = React.ComponentProps<typeof EChartBox>["option"];

type VerdictTone = "improved" | "regressed" | "neutral";

interface VerdictInfo {
  tone: VerdictTone;
  headline: string;
  detail: string;
}

interface KpiCard {
  label: string;
  value: number;
  display: string;
}

const COLOR_BG = "#0B0B0D";
const COLOR_PANEL = "#131317";
const COLOR_CRIMSON = "#E11D48";
const COLOR_EMERALD = "#10B981";
const COLOR_AMBER = "#F59E0B";
const COLOR_TEXT = "#E5E7EB";
const COLOR_MUTED = "#9CA3AF";
const COLOR_BORDER = "#26262E";
const COLOR_GRID = "rgba(255, 255, 255, 0.06)";

const campaignId = (c: HistoryCampaign): string => c.id ?? c.campaign_id ?? "";

const campaignName = (c: HistoryCampaign): string =>
  c.name ?? c.campaign_name ?? "Untitled Campaign";

const recencyMs = (c: HistoryCampaign): number => {
  const startedAtMs = (c as { started_at_ms?: number }).started_at_ms;
  if (typeof startedAtMs === "number" && Number.isFinite(startedAtMs)) {
    return startedAtMs;
  }
  const startedMs = (c as { started_ms?: number }).started_ms;
  if (typeof startedMs === "number" && Number.isFinite(startedMs)) {
    return startedMs;
  }
  const raw = c.started_at ?? c.created_at;
  if (raw) {
    const t = Date.parse(raw);
    if (!Number.isNaN(t)) {
      return t;
    }
  }
  return 0;
};

const formatNumber = (n: number): string => {
  if (!Number.isFinite(n)) {
    return "0";
  }
  return Number.isInteger(n)
    ? n.toLocaleString("en-US")
    : n.toLocaleString("en-US", { maximumFractionDigits: 2 });
};

const formatSigned = (n: number): string =>
  n > 0 ? `+${formatNumber(n)}` : n < 0 ? formatNumber(n) : "0";

const formatInt = (n: number | null | undefined): string =>
  typeof n === "number" && Number.isFinite(n)
    ? Math.round(n).toLocaleString("en-US")
    : "—";

const formatTimestamp = (c: HistoryCampaign): string => {
  const startedAtMs = (c as { started_at_ms?: number }).started_at_ms;
  if (typeof startedAtMs === "number" && Number.isFinite(startedAtMs)) {
    return new Date(startedAtMs).toLocaleString();
  }
  const startedMs = (c as { started_ms?: number }).started_ms;
  if (typeof startedMs === "number" && Number.isFinite(startedMs)) {
    return new Date(startedMs).toLocaleString();
  }
  const raw = c.started_at ?? c.created_at;
  if (raw) {
    const d = new Date(raw);
    if (!Number.isNaN(d.getTime())) {
      return d.toLocaleString();
    }
    return raw;
  }
  return "—";
};

const deltaColor = (v: number): string =>
  v > 0 ? COLOR_EMERALD : v < 0 ? COLOR_CRIMSON : COLOR_MUTED;

const buildVerdict = (diff: CampaignDiff): VerdictInfo => {
  const covDelta = diff.peak_cov_delta ?? diff.cov_edges_delta ?? 0;
  const execsSecDelta = diff.peak_execs_per_sec_delta ?? diff.execs_delta ?? 0;
  const moreCov = diff.more_coverage ?? covDelta > 0;
  const isFaster = diff.faster ?? execsSecDelta > 0;

  if (moreCov || isFaster) {
    const gains: string[] = [];
    if (moreCov) {
      gains.push("expanded coverage");
    }
    if (isFaster) {
      gains.push("higher throughput");
    }
    return {
      tone: "improved",
      headline: "B improves on A",
      detail: `Compare campaign shows ${gains.join(" and ")} versus the base campaign.`,
    };
  }
  if (covDelta < 0 || execsSecDelta < 0) {
    const losses: string[] = [];
    if (covDelta < 0) {
      losses.push("coverage edges");
    }
    if (execsSecDelta < 0) {
      losses.push("total executions");
    }
    return {
      tone: "regressed",
      headline: "Regression detected",
      detail: `Compare campaign trails the base campaign in ${losses.join(" and ")}.`,
    };
  }
  return {
    tone: "neutral",
    headline: "Neutral delta",
    detail: "No meaningful movement in coverage or throughput between campaigns.",
  };
};

const verdictToneStyle: Record<
  VerdictTone,
  { background: string; border: string; color: string }
> = {
  improved: {
    background: "rgba(16, 185, 129, 0.12)",
    border: `1px solid ${COLOR_EMERALD}`,
    color: COLOR_EMERALD,
  },
  regressed: {
    background: "rgba(225, 29, 72, 0.12)",
    border: `1px solid ${COLOR_CRIMSON}`,
    color: COLOR_CRIMSON,
  },
  neutral: {
    background: "rgba(245, 158, 11, 0.12)",
    border: `1px solid ${COLOR_AMBER}`,
    color: COLOR_AMBER,
  },
};

const panelStyle: React.CSSProperties = {
  background: COLOR_PANEL,
  border: `1px solid ${COLOR_BORDER}`,
  borderRadius: 10,
  padding: 16,
};

const panelTitleStyle: React.CSSProperties = {
  fontSize: 12,
  fontWeight: 700,
  letterSpacing: 0.8,
  textTransform: "uppercase",
  color: COLOR_MUTED,
  marginBottom: 12,
};

const thStyle: React.CSSProperties = {
  textAlign: "left",
  color: COLOR_MUTED,
  fontSize: 11,
  fontWeight: 600,
  textTransform: "uppercase",
  letterSpacing: 0.6,
  padding: "8px 10px",
  whiteSpace: "nowrap",
};

const tdStyle: React.CSSProperties = {
  padding: "8px 10px",
  color: COLOR_TEXT,
  fontSize: 13,
  verticalAlign: "top",
};

const numTdStyle: React.CSSProperties = {
  ...tdStyle,
  textAlign: "right",
  fontVariantNumeric: "tabular-nums",
};

export function CompareView({ currentCampaignId }: CompareViewProps) {
  const [campaigns, setCampaigns] = useState<HistoryCampaign[]>([]);
  const [loadingCampaigns, setLoadingCampaigns] = useState<boolean>(false);
  const [campaignError, setCampaignError] = useState<string | null>(null);
  const [baseId, setBaseId] = useState<string>("");
  const [compareId, setCompareId] = useState<string>("");
  const [diff, setDiff] = useState<CampaignDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState<boolean>(false);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [compareTick, setCompareTick] = useState<number>(0);

  const loadCampaigns = useCallback(async () => {
    setLoadingCampaigns(true);
    setCampaignError(null);
    try {
      const list = await fetchHistoryCampaigns();
      const sorted = [...list].sort((a, b) => recencyMs(b) - recencyMs(a));
      setCampaigns(sorted);

      let defaults: { base: string; compare: string };
      if (
        currentCampaignId &&
        sorted.some((c) => campaignId(c) === currentCampaignId)
      ) {
        const others = sorted.filter((c) => campaignId(c) !== currentCampaignId);
        defaults = {
          base: others.length > 0 ? campaignId(others[0]) : "",
          compare: currentCampaignId,
        };
      } else if (sorted.length >= 2) {
        defaults = { base: campaignId(sorted[1]), compare: campaignId(sorted[0]) };
      } else {
        defaults = {
          base: sorted.length === 1 ? campaignId(sorted[0]) : "",
          compare: "",
        };
      }

      setBaseId((prev) =>
        prev && sorted.some((c) => campaignId(c) === prev) ? prev : defaults.base
      );
      setCompareId((prev) =>
        prev && sorted.some((c) => campaignId(c) === prev)
          ? prev
          : defaults.compare
      );
    } catch (err) {
      setCampaignError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingCampaigns(false);
    }
  }, [currentCampaignId]);

  useEffect(() => {
    void loadCampaigns();
  }, [loadCampaigns]);

  const canCompare = Boolean(baseId) && Boolean(compareId) && baseId !== compareId;

  useEffect(() => {
    if (!canCompare) {
      setDiff(null);
      setDiffError(null);
      return;
    }
    let cancelled = false;
    setDiffLoading(true);
    setDiffError(null);
    fetchCampaignDiff(baseId, compareId)
      .then((d) => {
        if (!cancelled) {
          setDiff(d);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setDiff(null);
          setDiffError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (!cancelled) {
          setDiffLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [baseId, compareId, compareTick, canCompare]);

  const verdict = useMemo<VerdictInfo | null>(
    () => (diff ? buildVerdict(diff) : null),
    [diff]
  );

  const kpiCards: KpiCard[] = diff
    ? (() => {
        const covDelta = diff.peak_cov_delta ?? diff.cov_edges_delta ?? 0;
        const featDelta = diff.peak_features_delta ?? diff.corpus_count_delta ?? 0;
        const execsSecDelta =
          diff.peak_execs_per_sec_delta ?? diff.execs_delta ?? 0;
        const crashDelta = diff.unique_crashes_delta ?? 0;
        const cards: KpiCard[] = [
          {
            label: "Peak Coverage Delta",
            value: covDelta,
            display: formatSigned(covDelta),
          },
          {
            label: "Peak Features Delta",
            value: featDelta,
            display: formatSigned(featDelta),
          },
          {
            label: "Peak Exec/s Delta",
            value: execsSecDelta,
            display: formatSigned(execsSecDelta),
          },
          {
            label: "Unique Crashes Delta",
            value: crashDelta,
            display: formatSigned(crashDelta),
          },
        ];
        if (
          typeof diff.base_peak_cov === "number" &&
          typeof diff.compare_peak_cov === "number"
        ) {
          cards.push({
            label: "Compare vs Base Peak Cov",
            value: diff.compare_peak_cov,
            display: `${formatSigned(diff.compare_peak_cov)} vs ${formatSigned(
              diff.base_peak_cov
            )}`,
          });
        }
        return cards;
      })()
    : [];

  const chartOption = useMemo<EChartOption | null>(() => {
    if (!diff) {
      return null;
    }
    const covDelta = diff.peak_cov_delta ?? diff.cov_edges_delta ?? 0;
    const featDelta = diff.peak_features_delta ?? diff.corpus_count_delta ?? 0;
    const execsSecDelta = diff.peak_execs_per_sec_delta ?? diff.execs_delta ?? 0;
    const crashDelta = diff.unique_crashes_delta ?? 0;
    const deltas = [
      { name: "Peak Coverage Delta", value: covDelta },
      { name: "Peak Features Delta", value: featDelta },
      { name: "Peak Exec/s Delta", value: execsSecDelta },
      { name: "Unique Crashes Delta", value: crashDelta },
    ];
    return {
      backgroundColor: "transparent",
      animation: false,
      grid: { left: 64, right: 24, top: 32, bottom: 44 },
      tooltip: {
        trigger: "axis",
        backgroundColor: COLOR_PANEL,
        borderColor: COLOR_BORDER,
        textStyle: { color: COLOR_TEXT, fontSize: 12 },
        formatter: (params: unknown) => {
          const list = Array.isArray(params) ? params : [params];
          return list
            .map((p) => {
              const item = p as { name?: string; value?: unknown };
              const v =
                typeof item.value === "number"
                  ? item.value
                  : Number(item.value);
              return `${item.name ?? ""}: ${formatSigned(
                Number.isFinite(v) ? v : 0
              )}`;
            })
            .join("\n");
        },
      },
      xAxis: {
        type: "category",
        data: deltas.map((d) => d.name),
        axisLine: { lineStyle: { color: COLOR_BORDER } },
        axisTick: { show: false },
        axisLabel: { color: COLOR_MUTED, fontSize: 11, interval: 0 },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: COLOR_MUTED, fontSize: 11 },
        splitLine: { lineStyle: { color: COLOR_GRID } },
      },
      series: [
        {
          type: "bar",
          barWidth: "55%",
          data: deltas.map((d) => ({
            value: d.value,
            itemStyle: {
              color:
                d.value > 0
                  ? COLOR_EMERALD
                  : d.value < 0
                    ? COLOR_CRIMSON
                    : "#6B7280",
              borderRadius: d.value >= 0 ? [4, 4, 0, 0] : [0, 0, 4, 4],
            },
          })),
          label: {
            show: true,
            position: "top",
            color: COLOR_TEXT,
            fontSize: 11,
            formatter: (params: unknown) => {
              const item = params as { value?: unknown };
              const v =
                typeof item.value === "number"
                  ? item.value
                  : Number(item.value);
              return formatSigned(Number.isFinite(v) ? v : 0);
            },
          },
        },
      ],
    };
  }, [diff]);

  const selectStyle: React.CSSProperties = {
    width: "100%",
    marginTop: 6,
    background: COLOR_PANEL,
    color: COLOR_TEXT,
    border: `1px solid ${COLOR_BORDER}`,
    borderRadius: 8,
    padding: "9px 10px",
    fontSize: 13,
    outline: "none",
  };

  const labelStyle: React.CSSProperties = {
    display: "block",
    fontSize: 11,
    fontWeight: 700,
    letterSpacing: 0.6,
    textTransform: "uppercase",
    color: COLOR_MUTED,
  };

  const refreshButtonStyle: React.CSSProperties = {
    background: "transparent",
    color: COLOR_TEXT,
    border: `1px solid ${COLOR_BORDER}`,
    borderRadius: 8,
    padding: "9px 14px",
    fontSize: 13,
    cursor: loadingCampaigns ? "wait" : "pointer",
  };

  const compareButtonStyle: React.CSSProperties = {
    background: canCompare ? COLOR_CRIMSON : "#3A3A42",
    color: "#FFFFFF",
    border: "none",
    borderRadius: 8,
    padding: "10px 16px",
    fontSize: 13,
    fontWeight: 700,
    cursor: canCompare && !diffLoading ? "pointer" : "not-allowed",
    whiteSpace: "nowrap",
  };

  return (
    <div
      style={{
        background: COLOR_BG,
        color: COLOR_TEXT,
        minHeight: "100%",
        padding: 24,
        boxSizing: "border-box",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 12,
          marginBottom: 20,
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: 20, fontWeight: 700 }}>
            Campaign Comparison
          </h2>
          <p style={{ margin: "6px 0 0", color: COLOR_MUTED, fontSize: 13 }}>
            Diff two persisted SQLite fuzzing campaigns side-by-side.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadCampaigns()}
          disabled={loadingCampaigns}
          style={refreshButtonStyle}
        >
          {loadingCampaigns ? "Refreshing..." : "Refresh Campaigns"}
        </button>
      </header>

      {campaignError && (
        <div
          style={{
            background: "rgba(225, 29, 72, 0.12)",
            border: `1px solid ${COLOR_CRIMSON}`,
            color: COLOR_CRIMSON,
            borderRadius: 8,
            padding: "10px 12px",
            fontSize: 13,
            marginBottom: 16,
          }}
        >
          Failed to load campaigns: {campaignError}
        </div>
      )}

      {campaigns.length < 2 ? (
        <div
          style={{
            ...panelStyle,
            textAlign: "center",
            padding: "32px 16px",
            marginBottom: 16,
          }}
        >
          <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 8 }}>
            Not enough campaigns stored in SQLite
          </div>
          <div style={{ color: COLOR_MUTED, fontSize: 13 }}>
            At least two persisted campaigns are required to run a comparison.
            Found {campaigns.length}.
          </div>
        </div>
      ) : (
        <>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr auto",
              gap: 12,
              alignItems: "end",
              marginBottom: 12,
            }}
          >
            <label style={{ display: "block" }}>
              <span style={labelStyle}>Base Campaign (A)</span>
              <select
                value={baseId}
                onChange={(e) => setBaseId(e.target.value)}
                style={selectStyle}
              >
                {campaigns.map((c) => {
                  const id = campaignId(c);
                  return (
                    <option key={id || "empty-a"} value={id}>
                      {campaignName(c)} · {id.slice(0, 8)}
                    </option>
                  );
                })}
              </select>
            </label>
            <label style={{ display: "block" }}>
              <span style={labelStyle}>Compare Campaign (B)</span>
              <select
                value={compareId}
                onChange={(e) => setCompareId(e.target.value)}
                style={selectStyle}
              >
                {campaigns.map((c) => {
                  const id = campaignId(c);
                  return (
                    <option key={id || "empty-b"} value={id}>
                      {campaignName(c)} · {id.slice(0, 8)}
                    </option>
                  );
                })}
              </select>
            </label>
            <button
              type="button"
              onClick={() => setCompareTick((t) => t + 1)}
              disabled={!canCompare || diffLoading}
              style={compareButtonStyle}
            >
              {diffLoading ? "Comparing..." : "Compare Campaigns"}
            </button>
          </div>

          {baseId && compareId && baseId === compareId && (
            <div
              style={{
                border: `1px dashed ${COLOR_AMBER}`,
                color: COLOR_AMBER,
                borderRadius: 8,
                padding: "8px 12px",
                fontSize: 13,
                marginBottom: 12,
              }}
            >
              Select two distinct campaigns to compute a diff.
            </div>
          )}

          {diffError && (
            <div
              style={{
                background: "rgba(225, 29, 72, 0.12)",
                border: `1px solid ${COLOR_CRIMSON}`,
                color: COLOR_CRIMSON,
                borderRadius: 8,
                padding: "10px 12px",
                fontSize: 13,
                marginBottom: 16,
              }}
            >
              Failed to compute diff: {diffError}
            </div>
          )}

          {verdict && (
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 4,
                borderRadius: 10,
                padding: "12px 16px",
                marginBottom: 16,
                ...verdictToneStyle[verdict.tone],
              }}
            >
              <span style={{ fontSize: 15, fontWeight: 700 }}>
                {verdict.headline}
              </span>
              <span style={{ fontSize: 13, opacity: 0.9 }}>{verdict.detail}</span>
            </div>
          )}

          {kpiCards.length > 0 && (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
                gap: 12,
                marginBottom: 16,
              }}
            >
              {kpiCards.map((kpi) => (
                <div key={kpi.label} style={panelStyle}>
                  <div
                    style={{
                      color: COLOR_MUTED,
                      fontSize: 11,
                      fontWeight: 600,
                      textTransform: "uppercase",
                      letterSpacing: 0.6,
                      marginBottom: 8,
                    }}
                  >
                    {kpi.label}
                  </div>
                  <div
                    style={{
                      fontSize: 22,
                      fontWeight: 700,
                      fontVariantNumeric: "tabular-nums",
                      color: deltaColor(kpi.value),
                    }}
                  >
                    {kpi.display}
                  </div>
                </div>
              ))}
            </div>
          )}

          {chartOption && (
            <div style={{ ...panelStyle, marginBottom: 16 }}>
              <div style={panelTitleStyle}>Metric Deltas (B minus A)</div>
              <EChartBox option={chartOption} height={280} />
            </div>
          )}
        </>
      )}

      <div style={panelStyle}>
        <div style={panelTitleStyle}>Persisted Campaigns Ledger</div>
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr>
                <th style={thStyle}>Campaign ID</th>
                <th style={thStyle}>Name</th>
                <th style={thStyle}>Target</th>
                <th style={{ ...thStyle, textAlign: "right" }}>Total Execs</th>
                <th style={{ ...thStyle, textAlign: "right" }}>Cov Edges</th>
                <th style={{ ...thStyle, textAlign: "right" }}>
                  Unique Crashes
                </th>
                <th style={thStyle}>Started</th>
              </tr>
            </thead>
            <tbody>
              {campaigns.map((c, i) => {
                const id = campaignId(c);
                return (
                  <tr
                    key={id ? `${id}-${i}` : `row-${i}`}
                    style={{ borderTop: `1px solid ${COLOR_BORDER}` }}
                  >
                    <td style={tdStyle}>
                      <code style={{ fontSize: 12 }}>{id || "—"}</code>
                    </td>
                    <td style={tdStyle}>{campaignName(c)}</td>
                    <td style={tdStyle}>{c.target_id ?? "—"}</td>
                    <td style={numTdStyle}>{formatInt(c.total_execs)}</td>
                    <td style={numTdStyle}>{formatInt(c.cov_edges)}</td>
                    <td style={numTdStyle}>{formatInt(c.unique_crashes)}</td>
                    <td style={tdStyle}>{formatTimestamp(c)}</td>
                  </tr>
                );
              })}
              {campaigns.length === 0 && (
                <tr style={{ borderTop: `1px solid ${COLOR_BORDER}` }}>
                  <td
                    colSpan={7}
                    style={{ ...tdStyle, color: COLOR_MUTED }}
                  >
                    No persisted campaigns found in SQLite.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default CompareView;
