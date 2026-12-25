import React, { useEffect, useRef } from "react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";

export interface UPlotSeriesSpec {
  label: string;
  stroke: string;
  fill?: string;
  width?: number;
  dash?: number[];
  scale?: string;
}

export interface UPlotChartProps {
  title: string;
  subtitle?: string;
  height?: number;
  series: UPlotSeriesSpec[];
  getData: () => uPlot.AlignedData;
  subscribe: (onTick: () => void) => () => void;
  yLabel?: string;
  rightYLabel?: string;
  thresholdY?: number;
  thresholdLabel?: string;
}

const CARD_BORDER = "#0b0b0f";
const GRID = "#1c1c26";
const TICK = "#8b8b9c";
const CRIMSON = "#ff1e38";

const UPlotChart: React.FC<UPlotChartProps> = ({
  title,
  subtitle,
  height = 260,
  series,
  getData,
  subscribe,
  yLabel,
  rightYLabel,
  thresholdY,
  thresholdLabel,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const uplotRef = useRef<uPlot | null>(null);
  const badgeValueRefs = useRef<(HTMLSpanElement | null)[]>([]);
  const subRef = useRef<(() => void) | null>(null);

  // Sync threshold values to refs to avoid stale closures in the draw hook
  const thresholdYRef = useRef<number | undefined>(thresholdY);
  const thresholdLabelRef = useRef<string | undefined>(thresholdLabel);

  useEffect(() => {
    thresholdYRef.current = thresholdY;
    thresholdLabelRef.current = thresholdLabel;
  }, [thresholdY, thresholdLabel]);

  useEffect(() => {
    if (!containerRef.current) return;

    const data = getData();
    const safeData: uPlot.AlignedData =
      data[0].length === 0
        ? [[0], ...series.map(() => [0])]
        : data;

    const opts: uPlot.Options = {
      width: Math.max(200, containerRef.current.clientWidth),
      height,
      legend: { show: false },
      scales: {
        x: { time: false },
        y: { auto: true },
        ...(rightYLabel ? { y2: { auto: true } } : {}),
      },
      axes: [
        {
          // axes[0] is the bottom X axis
          side: 0,
          stroke: GRID,
          ticks: { stroke: GRID, size: 3 },
          font: "11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        },
        {
          // axes[1] is the left Y axis
          side: 1,
          scale: "y",
          stroke: GRID,
          ticks: { stroke: GRID, size: 3 },
          label: yLabel,
          font: "11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        },
        ...(rightYLabel
          ? [
              {
                // axes[2] is the right Y axis
                side: 2,
                scale: "y2",
                stroke: GRID,
                ticks: { stroke: GRID, size: 3 },
                label: rightYLabel,
                grid: { show: false },
                font: "11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              },
            ]
          : []),
      ],
      series: [
        {},
        ...series.map((s) => ({
          label: s.label,
          stroke: s.stroke,
          width: s.width ?? 2,
          fill: s.fill,
          dash: s.dash,
          scale: s.scale ?? "y",
          points: { show: false },
        })),
      ],
      cursor: {
        show: true,
        drag: { x: false, y: false, setScale: false },
        points: { show: false },
      },
      hooks: {
        draw: [
          (u: uPlot) => {
            const tY = thresholdYRef.current;
            const tL = thresholdLabelRef.current;
            if (tY !== undefined) {
              const px = u.valToPos(tY, "y", true);
              if (px >= u.bbox.top && px <= u.bbox.top + u.bbox.height) {
                const ctx = u.ctx;
                ctx.save();
                ctx.strokeStyle = CRIMSON;
                ctx.lineWidth = 1;
                ctx.setLineDash([5, 4]);
                ctx.beginPath();
                ctx.moveTo(0, Math.round(px) + 0.5);
                ctx.lineTo(u.bbox.left + u.bbox.width, Math.round(px) + 0.5);
                ctx.stroke();
                ctx.restore();

                if (tL) {
                  ctx.save();
                  ctx.font =
                    "10px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
                  ctx.fillStyle = CRIMSON;
                  ctx.textBaseline = "bottom";
                  ctx.fillText(tL, u.bbox.left + 8, Math.round(px) - 4);
                  ctx.restore();
                }
              }
            }
          },
        ],
      },
      class: "obsidian-uplot",
    };

    const plot = new uPlot(opts, safeData, containerRef.current);
    uplotRef.current = plot;

    const onTick = () => {
      const d = getData();
      plot.setData(d, true);
      if (d[0]?.length > 0) {
        series.forEach((_, i) => {
          const el = badgeValueRefs.current[i];
          if (el) {
            const arr = d[i + 1] as number[] | undefined;
            const last = arr && arr.length ? arr[arr.length - 1] : 0;
            el.textContent = String(last);
          }
        });
      }
    };

    subRef.current = subscribe(onTick);

    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = entry.contentRect.width;
        if (w > 0) {
          plot.setSize({ width: Math.floor(w), height });
        }
      }
    });
    if (containerRef.current) {
      ro.observe(containerRef.current);
    }

    return () => {
      if (subRef.current) {
        subRef.current();
        subRef.current = null;
      }
      ro.disconnect();
      plot.destroy();
      uplotRef.current = null;
    };
  }, [getData, height, series, subscribe, yLabel, rightYLabel]);

  return (
    <div
      style={{
        background: "#08080c",
        border: `1px solid ${CARD_BORDER}`,
        borderRadius: 8,
        padding: "14px 16px 16px",
        fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        color: "#c9c9d4",
        width: "100%",
        boxSizing: "border-box",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "baseline",
          justifyContent: "space-between",
          gap: 16,
          marginBottom: 10,
        }}
      >
        <div style={{ minWidth: 0 }}>
          <div
            style={{
              fontSize: 12,
              fontWeight: 700,
              letterSpacing: 0.14,
              textTransform: "uppercase",
              color: "#e6e6ee",
              whiteSpace: "nowrap",
              overflow: "hidden",
              textOverflow: "ellipsis",
            }}
          >
            {title}
          </div>
          {subtitle && (
            <div
              style={{
                fontSize: 10.5,
                letterSpacing: 0.06,
                textTransform: "uppercase",
                color: TICK,
                marginTop: 2,
              }}
            >
              {subtitle}
            </div>
          )}
        </div>
        <div
          style={{
            display: "flex",
            gap: 8,
            flexShrink: 0,
            flexWrap: "wrap",
            justifyContent: "flex-end",
          }}
        >
          {series.map((s, i) => (
            <span
              key={s.label}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                fontSize: 11,
                fontWeight: 600,
                fontVariantNumeric: "tabular-nums",
                color: s.stroke,
                background: "#0c0c12",
                border: `1px solid ${s.stroke}33`,
                borderRadius: 6,
                padding: "3px 8px",
                lineHeight: 1,
              }}
            >
              <span
                style={{
                  width: 7,
                  height: 7,
                  borderRadius: "50%",
                  background: s.stroke,
                  display: "inline-block",
                }}
              />
              {s.label}
              <span
                ref={(el) => {
                  badgeValueRefs.current[i] = el;
                }}
                style={{ marginLeft: 4 }}
              />
            </span>
          ))}
        </div>
      </div>

      <div
        ref={containerRef}
        style={{
          position: "relative",
          width: "100%",
          height,
        }}
      />
    </div>
  );
};

export default UPlotChart;
