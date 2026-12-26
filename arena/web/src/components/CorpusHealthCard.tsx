import React from 'react';

export interface CorpusHealthCardProps {
  seedCount: number;
  totalBytes: number;
  meanEntropy: number;
  bloatRatio?: number;
  topMutator?: string;
  maxDepth?: number;
}

export function CorpusHealthCard({
  seedCount,
  totalBytes,
  meanEntropy,
  bloatRatio = 0,
  topMutator = "havoc",
  maxDepth = 0,
}: CorpusHealthCardProps): React.ReactElement {
  const healthStatus: string = bloatRatio < 0.25 ? "Lean" : "Run cmin";

  return (
    <div className="arena-glass rounded-[12px] p-3 space-y-2 border border-white/10 backdrop-blur-sm">
      <h3 className="text-[var(--text-primary)] font-semibold text-sm">Corpus Health and Genealogy</h3>

      <div className="space-y-1">
        <div className="flex justify-between items-center text-xs text-[var(--text-muted)]">
          <span className="truncate max-w-[120px]">Mean Shannon Entropy</span>
          <span className={`font-mono ${meanEntropy > 6 ? 'text-[var(--accent-primary)]' : ''}`}>
            {meanEntropy.toFixed(2)} bits/B
          </span>
        </div>
        <div className="flex justify-between items-center text-xs text-[var(--text-muted)]">
          <span>Total Seeds</span>
          <span className="font-mono">{seedCount.toLocaleString()}</span>
        </div>
        <div className="flex justify-between items-center text-xs text-[var(--text-muted)]">
          <span>Total Bytes</span>
          <span className="font-mono">{(totalBytes / 1024).toFixed(1)} KB</span>
        </div>
      </div>

      <div className="space-y-1 pt-1 border-t border-white/10">
        <div className="flex justify-between items-center text-xs text-[var(--text-muted)]">
          <span>Bloat Ratio</span>
          <span className="font-mono">{(bloatRatio * 100).toFixed(0)}%</span>
        </div>
        <div className="w-full h-2 bg-[var(--bg-surface)] rounded-full overflow-hidden">
          <div
            className="h-full bg-gradient-to-r from-cyan-500 to-purple-500 transition-all duration-300"
            style={{ width: `${Math.min(bloatRatio * 100, 100)}%` }}
          />
        </div>
      </div>

      <div className="flex justify-between items-center pt-1 border-t border-white/10">
        <div className="flex items-center gap-2 text-xs">
          <span className="text-[var(--text-secondary)] truncate max-w-[160px]">{topMutator}</span>
          {seedCount > 0 && (
            <span className="px-1.5 py-0.5 bg-white/10 rounded text-[var(--text-muted)] text-[10px]">
              depth: {maxDepth}
            </span>
          )}
        </div>
        <span
          className={`px-2 py-0.5 rounded-full text-xs font-medium ${
            bloatRatio < 0.25 ? "bg-emerald-500/20 text-emerald-400" : "bg-red-500/20 text-red-400"
          }`}
        >
          {healthStatus}
        </span>
      </div>
    </div>
  );
}