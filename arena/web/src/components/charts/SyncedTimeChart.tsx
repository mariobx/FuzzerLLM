import { useEffect, useMemo, useRef, useState } from "react";
import { HelpCircle } from "lucide-react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";

export interface ChartSeriesDef {
  label: string;
  colorVar: string;
  fillAlpha?: number;
  width?: number;
}

export interface SyncedTimeChartProps {
  title: string;
  helpKey?: string;
  unit?: string;
  timestamps: number[];
  seriesData: number[][];
  series: ChartSeriesDef[];
  crashTimestamps?: number[];
  height?: number;
  syncKey?: string;
  formatValue?: (v: number) => string;
}

interface SeriesStats {
  current: number | null;
  average: number | null;
  peak: number | null;
}

const EMPTY_VALUES: number[] = [];
const AXIS_FONT = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
const HELP_TEXT =
  "Current, average, and peak values for the loaded time range. Sustained shifts from baseline are the signal to check.";

function defaultFormatValue(value: number): string {
  if (!Number.isFinite(value)) {
    return "n/a";
  }

  const absolute = Math.abs(value);
  if (absolute >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(2)}M`;
  }
  if (absolute >= 100_000) {
    return Math.round(value).toLocaleString("en-US");
  }
  return value.toLocaleString("en-US", { maximumFractionDigits: 2 });
}

function resolveCssVar(name: string, fallback: string): string {
  const value = getComputedStyle(document.documentElement)
    .getPropertyValue(name)
    .trim();
  return value.length > 0 ? value : fallback;
}

function withAlpha(color: string, alpha: number): string {
  const safeAlpha = Number.isFinite(alpha)
    ? Math.min(1, Math.max(0, alpha))
    : 0;
  const alphaText = Number(safeAlpha.toFixed(3)).toString();
  const trimmed = color.trim();

  const hexMatch = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(trimmed);
  if (hexMatch) {
    const raw = hexMatch[1] ?? "";
    const expanded =
      raw.length === 3
        ? raw
            .split("")
            .map((character) => character + character)
            .join("")
        : raw;
    const packed = Number.parseInt(expanded, 16);
    if (!Number.isNaN(packed)) {
      const red = (packed >> 16) & 255;
      const green = (packed >> 8) & 255;
      const blue = packed & 255;
      return `rgba(${red}, ${green}, ${blue}, ${alphaText})`;
    }
  }

  const rgbMatch =
    /^rgba?\(\s*([^,]+)\s*,\s*([^,]+)\s*,\s*([^,)]+)(?:\s*,\s*[^)]+)?\s*\)$/i.exec(
      trimmed,
    );
  if (rgbMatch) {
    const red = (rgbMatch[1] ?? "").trim();
    const green = (rgbMatch[2] ?? "").trim();
    const blue = (rgbMatch[3] ?? "").trim();
    if (red && green && blue) {
      return `rgba(${red}, ${green}, ${blue}, ${alphaText})`;
    }
  }

  const percentage = Number((safeAlpha * 100).toFixed(2)).toString();
  return `color-mix(in srgb, ${trimmed} ${percentage}%, transparent)`;
}

function formatStatValue(
  value: number | null,
  formatter: (value: number) => string,
): string {
  return value === null ? "..." : formatter(value);
}

function formatAxisTick(value: number, unit?: string): string {
  if (!Number.isFinite(value)) {
    return "";
  }
  if (unit === "%") {
    return `${Math.round(value)}%`;
  }
  if (Math.abs(value) >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(1)}M`;
  }
  if (Math.abs(value) >= 1_000) {
    return `${Math.round(value / 1_000)}k`;
  }
  return `${Number(value.toFixed(1))}`;
}

export function SyncedTimeChart({
  title,
  helpKey,
  unit,
  timestamps,
  seriesData,
  series,
  crashTimestamps,
  height = 180,
  syncKey = "arena-telemetry",
  formatValue,
}: SyncedTimeChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<uPlot | null>(null);
  const [themeRevision, setThemeRevision] = useState(0);

  const seriesCount = series.length;
  const isEmpty = timestamps.length === 0 || seriesCount === 0;
  const crashes = crashTimestamps ?? EMPTY_VALUES;
  const formatter = formatValue ?? defaultFormatValue;

  const alignedData = useMemo<uPlot.AlignedData>(() => {
    const columns: number[][] = [timestamps];
    for (let index = 0; index < seriesCount; index += 1) {
      columns.push(seriesData[index] ?? EMPTY_VALUES);
    }
    return columns as uPlot.AlignedData;
  }, [timestamps, seriesData, seriesCount]);

  const seriesKey = useMemo(
    () =>
      JSON.stringify(
        series.map((definition) => [
          definition.label,
          definition.colorVar,
          definition.fillAlpha ?? null,
          definition.width ?? null,
        ]),
      ),
    [series],
  );

  const stats = useMemo<SeriesStats[]>(() => {
    const result: SeriesStats[] = [];

    for (let seriesIndex = 0; seriesIndex < seriesCount; seriesIndex += 1) {
      const values = seriesData[seriesIndex];
      if (!values || values.length === 0) {
        result.push({ current: null, average: null, peak: null });
        continue;
      }

      let current: number | null = null;
      for (let index = values.length - 1; index >= 0; index -= 1) {
        const candidate = values[index];
        if (typeof candidate === "number" && Number.isFinite(candidate)) {
          current = candidate;
          break;
        }
      }

      let sum = 0;
      let count = 0;
      let peak = Number.NEGATIVE_INFINITY;
      for (let index = 0; index < values.length; index += 1) {
        const value = values[index];
        if (typeof value !== "number" || !Number.isFinite(value)) {
          continue;
        }
        sum += value;
        count += 1;
        if (value > peak) {
          peak = value;
        }
      }

      result.push({
        current,
        average: count > 0 ? sum / count : null,
        peak: count > 0 ? peak : null,
      });
    }

    return result;
  }, [seriesData, seriesCount]);

  const dataRef = useRef<uPlot.AlignedData>(alignedData);
  const seriesRef = useRef<ChartSeriesDef[]>(series);
  const crashesRef = useRef<number[]>(crashes);
  const heightRef = useRef<number>(height);

  useEffect(() => {
    dataRef.current = alignedData;
  }, [alignedData]);

  useEffect(() => {
    seriesRef.current = series;
  }, [series]);

  useEffect(() => {
    crashesRef.current = crashes;
  }, [crashes]);

  useEffect(() => {
    heightRef.current = height;
  }, [height]);

  useEffect(() => {
    if (typeof MutationObserver === "undefined") {
      return;
    }

    let timer: number | null = null;
    const observer = new MutationObserver(() => {
      if (timer !== null) {
        return;
      }
      timer = window.setTimeout(() => {
        timer = null;
        setThemeRevision((revision) => revision + 1);
      }, 50);
    });

    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "style", "data-theme", "data-mode"],
    });

    return () => {
      observer.disconnect();
      if (timer !== null) {
        window.clearTimeout(timer);
      }
    };
  }, []);

  useEffect(() => {
    const element = containerRef.current;
    if (!element || isEmpty) {
      return;
    }

    const sync = uPlot.sync(syncKey);
    const axisColor = resolveCssVar("--text-muted", "currentColor");
    const gridColor = resolveCssVar("--chart-grid", "transparent");
    const crashColor = resolveCssVar("--chart-crash", axisColor);
    const initialWidth = Math.max(
      1,
      Math.floor(element.clientWidth || element.parentElement?.clientWidth || 640),
    );
    const initialHeight = Math.max(1, Math.floor(heightRef.current));

    const drawCrashMarkers = (chart: uPlot): void => {
      const visibleCrashes = crashesRef.current;
      if (visibleCrashes.length === 0) {
        return;
      }

      const xScale = chart.scales.x;
      if (!xScale || xScale.min == null || xScale.max == null) {
        return;
      }

      const min = xScale.min;
      const max = xScale.max;
      const context = chart.ctx;
      const top = chart.bbox.top;
      const bottom = chart.bbox.top + chart.bbox.height;

      context.save();
      context.strokeStyle = crashColor;
      context.globalAlpha = 0.55;
      context.lineWidth = Math.max(1, window.devicePixelRatio || 1);
      context.beginPath();

      for (let index = 0; index < visibleCrashes.length; index += 1) {
        const timestamp = visibleCrashes[index];
        if (
          typeof timestamp !== "number" ||
          !Number.isFinite(timestamp) ||
          timestamp < min ||
          timestamp > max
        ) {
          continue;
        }

        const x = Math.round(chart.valToPos(timestamp, "x", true)) + 0.5;
        if (x <= chart.bbox.left || x >= chart.bbox.left + chart.bbox.width) {
          continue;
        }
        context.moveTo(x, top);
        context.lineTo(x, bottom);
      }

      context.stroke();
      context.restore();
    };

    const options: uPlot.Options = {
      width: initialWidth,
      height: initialHeight,
      legend: { show: false },
      cursor: {
        sync: {
          key: sync.key,
          setSeries: false,
        },
        drag: { x: false, y: false },
        points: { show: false },
      },
      scales: {
        x: { time: true },
        ...(unit === "%"
          ? { y: { auto: false, range: [0, 100] as uPlot.Range.MinMax } }
          : {}),
      },
      axes: [
        {
          stroke: axisColor,
          font: AXIS_FONT,
          grid: { stroke: gridColor, width: 1 },
          ticks: { stroke: gridColor, width: 1 },
        },
        {
          stroke: axisColor,
          font: AXIS_FONT,
          size: 62,
          grid: { stroke: gridColor, width: 1 },
          ticks: { stroke: gridColor, width: 1 },
          values: (_u, splits) =>
            splits.map((value) =>
              value == null ? "" : formatAxisTick(value, unit),
            ),
        },
      ],
      series: [
        {},
        ...seriesRef.current.map((definition) => {
          const stroke = resolveCssVar(definition.colorVar, "currentColor");
          return {
            label: definition.label,
            stroke,
            width: definition.width ?? 1.5,
            fill: withAlpha(stroke, definition.fillAlpha ?? 0.1),
            points: { show: false },
            spanGaps: true,
          };
        }),
      ],
      hooks: {
        draw: [drawCrashMarkers],
      },
    };

    const chart = new uPlot(options, dataRef.current, element);
    chartRef.current = chart;

    return () => {
      if (chartRef.current === chart) {
        chartRef.current = null;
      }
      chart.destroy();
    };
  }, [syncKey, seriesKey, isEmpty, themeRevision, unit]);

  useEffect(() => {
    const element = containerRef.current;
    if (!element || isEmpty) {
      return;
    }

    let lastWidth = 0;
    let lastHeight = 0;
    const targetHeight = Math.max(1, Math.floor(height));

    const applyWidth = (rawWidth: number): void => {
      const width = Math.floor(rawWidth);
      const chart = chartRef.current;
      if (!chart || width <= 0) {
        return;
      }
      if (width === lastWidth && targetHeight === lastHeight) {
        return;
      }

      lastWidth = width;
      lastHeight = targetHeight;
      chart.setSize({ width, height: targetHeight });
    };

    applyWidth(element.clientWidth);

    if (typeof ResizeObserver === "undefined") {
      const handleWindowResize = (): void => {
        applyWidth(element.clientWidth);
      };
      window.addEventListener("resize", handleWindowResize);
      return () => {
        window.removeEventListener("resize", handleWindowResize);
      };
    }

    const observer = new ResizeObserver((entries) => {
      const entry = entries[entries.length - 1];
      if (!entry) {
        return;
      }
      applyWidth(entry.contentRect.width);
    });

    observer.observe(element);
    return () => {
      observer.disconnect();
    };
  }, [height, isEmpty]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || isEmpty) {
      return;
    }
    chart.setData(alignedData, true);
  }, [alignedData, isEmpty]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || isEmpty) {
      return;
    }
    chart.redraw();
  }, [crashTimestamps, isEmpty]);

  return (
    <section
      aria-label={title}
      className="rounded-lg border border-[color:var(--border-subtle)] bg-[var(--bg-surface)] p-3"
    >
      <div className="mb-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
        <div className="flex min-w-0 items-center gap-1.5">
          <h3 className="truncate text-xs font-medium text-[var(--text-primary)]">
            {title}
          </h3>
          {unit ? (
            <span className="shrink-0 text-[10px] text-[var(--text-muted)]">
              ({unit})
            </span>
          ) : null}
          {helpKey ? (
            <span
              data-help-key={helpKey}
              title={HELP_TEXT}
              className="inline-flex shrink-0 cursor-help text-[var(--text-muted)]"
            >
              <HelpCircle size={12} strokeWidth={1.75} aria-hidden="true" />
            </span>
          ) : null}
        </div>

        {seriesCount > 0 ? (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            {series.map((definition, index) => {
              const summary = stats[index] ?? {
                current: null,
                average: null,
                peak: null,
              };

              return (
                <div
                  key={`${definition.label}-${index}`}
                  className="flex items-center gap-1.5 whitespace-nowrap"
                >
                  <span
                    aria-hidden="true"
                    className="h-1.5 w-1.5 shrink-0 rounded-full"
                    style={{
                      backgroundColor: `var(${definition.colorVar})`,
                    }}
                  />
                  <span className="text-[11px] text-[var(--text-secondary)]">
                    {definition.label}
                  </span>
                  <div
                    title="Current / Avg / Peak"
                    className="flex items-center gap-1 font-mono-num font-mono tabular-nums text-[11px]"
                  >
                    <span className="text-[var(--text-muted)]">Current</span>
                    <span className="text-[var(--text-primary)]">
                      {formatStatValue(summary.current, formatter)}
                    </span>
                    <span className="text-[var(--text-muted)]">/</span>
                    <span className="text-[var(--text-muted)]">Avg</span>
                    <span className="text-[var(--text-primary)]">
                      {formatStatValue(summary.average, formatter)}
                    </span>
                    <span className="text-[var(--text-muted)]">/</span>
                    <span className="text-[var(--text-muted)]">Peak</span>
                    <span className="text-[var(--text-primary)]">
                      {formatStatValue(summary.peak, formatter)}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : null}
      </div>

      {isEmpty ? (
        <div
          style={{ height: Math.max(1, height) }}
          className="flex items-center justify-center text-xs text-[var(--text-muted)]"
        >
          Waiting for live telemetry samples...
        </div>
      ) : (
        <div ref={containerRef} className="w-full overflow-hidden" />
      )}
    </section>
  );
}

export default SyncedTimeChart;
