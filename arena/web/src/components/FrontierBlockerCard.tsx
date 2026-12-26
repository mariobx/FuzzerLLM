import React from 'react';

export interface FrontierBlockerItem {
  caller: string;
  uncovered_callees: string[];
  sink_roi_score: number;
  depth: number;
  recommended_focus: string;
}

export interface FrontierBlockerCardProps {
  blockers: FrontierBlockerItem[];
  loading?: boolean;
}

export function FrontierBlockerCard({ blockers, loading }: FrontierBlockerCardProps): React.ReactElement {
  if (loading || blockers.length === 0) {
    return <div className="arena-glass rounded-[12px] p-3 text-center">No frontier blockers reported yet.</div>;
  }

  return (
    <div className="arena-glass rounded-[12px] p-3 overflow-hidden">
      <h3 className="text-lg font-semibold mb-3 text-white">Coverage Frontier Blockers</h3>
      <ul className="space-y-2">
        {blockers.map((blocker) => (
          <li key={blocker.caller} className="flex flex-wrap items-center gap-2 text-sm text-white/80">
            <span className="font-mono text-xs bg-black/30 px-1.5 py-0.5 rounded">{blocker.caller}</span>
            <span className="text-muted">•</span>
            <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-blue/20 text-blue-100 text-xs">
              ROI: {blocker.sink_roi_score.toFixed(1)}
            </span>
            <span className="text-muted">•</span>
            <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-green/20 text-green-100 text-xs">
              {blocker.recommended_focus}
            </span>
            <span className="text-muted">•</span>
            <span className="text-xs">{blocker.uncovered_callees.length} uncovered callees</span>
          </li>
        ))}
      </ul>
    </div>
  );
}