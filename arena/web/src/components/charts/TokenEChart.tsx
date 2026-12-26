import { useEffect, useRef } from "react";
import * as echarts from "echarts";

const HTML_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

export function readCssToken(varName: string, fallback = "currentColor"): string {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return fallback;
  }

  try {
    const value = window
      .getComputedStyle(document.documentElement)
      .getPropertyValue(varName)
      .trim();
    return value.length > 0 ? value : fallback;
  } catch {
    return fallback;
  }
}

export function escapeTooltipHtml(raw: string): string {
  return raw.replace(/[&<>"']/g, (character) => HTML_ESCAPES[character] ?? character);
}

export interface TokenEChartProps {
  option: echarts.EChartsOption;
  height?: number;
  className?: string;
  ariaLabel?: string;
}

export function TokenEChart({ option, height = 280, className, ariaLabel }: TokenEChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<ReturnType<typeof echarts.init> | null>(null);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) {
      return;
    }

    const chart = echarts.init(container);
    chartRef.current = chart;

    let resizeObserver: ResizeObserver | undefined;
    if (typeof ResizeObserver !== "undefined") {
      resizeObserver = new ResizeObserver(() => {
        if (!chart.isDisposed()) {
          chart.resize();
        }
      });
      resizeObserver.observe(container);
    }

    return () => {
      resizeObserver?.disconnect();
      if (!chart.isDisposed()) {
        chart.dispose();
      }
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (chart && !chart.isDisposed()) {
      chart.setOption(option, { notMerge: true, lazyUpdate: true });
    }
  }, [option]);

  return (
    <div
      ref={containerRef}
      className={className}
      style={{ height, width: "100%" }}
      aria-label={ariaLabel}
    />
  );
}

export default TokenEChart;