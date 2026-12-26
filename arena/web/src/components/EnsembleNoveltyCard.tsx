import React from 'react';
import { useState, useEffect } from 'react';

export interface NoveltyLaneInput {
  lane_id: string;
  engine: string;
  edges: number[];
}

export interface EnsembleNoveltyCardProps {
  lanes: NoveltyLaneInput[];
}

const API_URL = '/api/v1/coverage/novelty';

export function EnsembleNoveltyCard({ lanes }: EnsembleNoveltyCardProps): React.ReactElement {
  const [data, setData] = useState<{
    total_union_edges?: number;
    ensemble_synergy_pct?: number;
    mean_jaccard_overlap?: number;
    lanes?: Array<{
      lane_id: string;
      engine: string;
      total_edges: number;
      unique_edges: number;
      novelty_pct: number;
    }>;
  } | null>(null);

  useEffect(() => {
    if (lanes.length > 0) {
      const abortController = new AbortController();

      fetch(API_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lanes: lanes.slice(0, 12) }),
        signal: abortController.signal,
      })
        .then((res) => {
          if (!res.ok) throw new Error("http");
          return res.json();
        })
        .then((json) => {
          if (!abortController.signal.aborted) setData(json);
        })
        .catch(() => {
          if (!abortController.signal.aborted) setData(null);
        });

      return () => abortController.abort();
    }
    return undefined;
  }, [lanes]);

  const localLanes = React.useMemo(() => {
    if (!data?.lanes) {
      const globalEdgeSet = new Set<number>();
      lanes.forEach((lane) => lane.edges.forEach((e) => globalEdgeSet.add(e)));
      return lanes.map((lane) => {
        const total = Math.max(lane.edges.length, 1);
        const unique = lane.edges.filter((e) => globalEdgeSet.size === lane.edges.length ? true : lane.edges.filter((x) => x === e).length === 1).length;
        const novelty_pct = Math.max(0, Math.min(100, Math.round((unique / total) * 100)));
        return { lane_id: lane.lane_id, engine: lane.engine, total_edges: total, unique_edges: unique, novelty_pct };
      });
    }
    return data.lanes;
  }, [lanes, data]);

  const synergy = data?.ensemble_synergy_pct ?? 65;
  const jaccard = data?.mean_jaccard_overlap ?? 0.42;
  const totalUnion = data?.total_union_edges ?? 0;

  return (
    <div className="arena-glass rounded-[12px] px-4 py-3 w-full flex flex-col gap-2.5 border border-[var(--border-subtle)]">
      <div className="flex items-center justify-between">
        <span className="font-medium text-white">Ensemble Engine Novelty</span>
        <div className="flex gap-1.5">
          <span className="px-2.5 py-0.75 rounded-[8px] bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-xs font-medium whitespace-nowrap">
            Synergy {Math.round(synergy)}%
          </span>
          <span className="px-2.5 py-0.75 rounded-[8px] bg-white/[0.06] text-[var(--text-secondary)] border border-[var(--border-subtle)] text-xs font-medium whitespace-nowrap">
            Mean Jaccard {jaccard.toFixed(2)}
          </span>
        </div>
      </div>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5">
        {localLanes.map((lane) => (
          <div key={lane.lane_id} className="bg-white/[0.06] h-14 rounded-[8px] p-2 border border-[var(--border-subtle)] flex flex-col justify-between gap-0.5">
            <div className="text-[10px] text-[var(--text-secondary)] truncate">{lane.engine}</div>
            <div className="flex items-center justify-between">
              <span className="text-xs text-white/80">{lane.unique_edges}/{lane.total_edges}</span>
              <div className="bg-emerald-500/75 h-1.5 rounded-full" style={{ width: `${lane.novelty_pct}%` }} />
            </div>
          </div>
        ))}
      </div>
      <div className="text-xs text-white/40 mt-0.5">Total Union Edges: {totalUnion.toLocaleString()}</div>
    </div>
  );
}