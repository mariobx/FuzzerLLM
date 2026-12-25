import React, { useEffect, useRef } from "react";
import * as echarts from "echarts";

interface EChartBoxProps {
  option: echarts.EChartsOption;
  height?: number;
  className?: string;
  onChartClick?: (params: unknown) => void;
}

const EChartBox: React.FC<EChartBoxProps> = ({
  option,
  height = 240,
  className,
  onChartClick,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const onChartClickRef = useRef<((params: unknown) => void) | undefined>(onChartClick);

  // Sync the click handler ref to avoid re-binding the event listener on every render
  useEffect(() => {
    onChartClickRef.current = onChartClick;
  }, [onChartClick]);

  // Initialize chart and ResizeObserver ONCE on mount
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const chart = echarts.init(el, undefined, { renderer: "canvas" });
    chartRef.current = chart;

    // Bind click listener once
    chart.on("click", (params: unknown) => {
      if (onChartClickRef.current) {
        onChartClickRef.current(params);
      }
    });

    const resizeObserver = new ResizeObserver(() => {
      chart.resize();
    });
    resizeObserver.observe(el);

    return () => {
      resizeObserver.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  // Update chart options smoothly without destroying the instance
  useEffect(() => {
    if (chartRef.current) {
      chartRef.current.setOption(option, { notMerge: true, lazyUpdate: true });
    }
  }, [option]);

  return (
    <div
      ref={containerRef}
      className={className}
      style={{ width: "100%", height }}
    />
  );
};

export default EChartBox;
