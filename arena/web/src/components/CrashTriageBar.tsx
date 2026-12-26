import React from 'react';

export interface CrashTriageSummaryItem {
  id: string;
  severity: string;
  is_security_impact?: boolean;
  security_impact?: boolean;
}

export interface CrashTriageBarProps {
  crashes: CrashTriageSummaryItem[];
  activeSeverity?: string | null;
  onSelectSeverity?: (sev: string | null) => void;
}

export function CrashTriageBar({
  crashes,
  activeSeverity = null,
  onSelectSeverity,
}: CrashTriageBarProps): React.ReactElement {
  const critical = crashes.filter(c => c.severity.toLowerCase() === 'critical').length;
  const high = crashes.filter(c => c.severity.toLowerCase() === 'high').length;
  const medium = crashes.filter(c => c.severity.toLowerCase() === 'medium').length;
  const low = crashes.filter(c => c.severity.toLowerCase() === 'low').length;
  const securityImpactCount = crashes.filter(c => Boolean(c.is_security_impact || c.security_impact)).length;

  const topPriorityBadge = critical > 0 
    ? 'P0 Action' 
    : high > 0 
      ? 'P1 Review' 
      : crashes.length === 0 
        ? 'Clear' 
        : 'Triaged';

  const severityCounts: Record<string, number> = {
    critical,
    high,
    medium,
    low,
  };

  return (
    <div className="arena-glass rounded-[12px] px-3.5 py-2.5 w-full flex flex-wrap items-center justify-between gap-3 border border-[var(--border-subtle)]">
      <div className="flex-1 min-w-0">
        <span className="font-semibold text-sm text-primary">{topPriorityBadge}</span>
        {critical > 0 && <span className="text-xs ml-2 text-danger">Critical: {critical}</span>}
        {securityImpactCount > 0 && (
          <span className="ml-2 text-xs text-[var(--accent-red)]">Security Impact: {securityImpactCount}</span>
        )}
      </div>

      <div className="flex gap-1.5 flex-wrap items-center min-w-0">
        <button
          onClick={() => onSelectSeverity?.(null)}
          className="w-auto text-[13px] px-2 py-1 rounded-[8px] border bg-white/[0.04] text-[var(--text-secondary)] hover:border-[var(--border-subtle)]/50 cursor-pointer transition-colors"
        >
          All ({crashes.length})
        </button>
        
        <button
          onClick={() => onSelectSeverity?.('critical')}
          className={`w-auto text-[13px] px-2 py-1 rounded-[8px] border backdrop-blur-sm hover:opacity-90 cursor-pointer transition-colors ${activeSeverity === 'critical' ? 'ring-1 ring-[var(--accent-red)] bg-red-500/15 text-red-300 border-red-500/30' : 'bg-white/[0.04] text-[var(--text-secondary)] border-[var(--border-subtle)]'}`}
        >
          Critical: {critical}
        </button>
        
        <button
          onClick={() => onSelectSeverity?.('high')}
          className={`w-auto text-[13px] px-2 py-1 rounded-[8px] border backdrop-blur-sm hover:opacity-90 cursor-pointer transition-colors ${activeSeverity === 'high' ? 'ring-1 ring-[var(--accent-red)] bg-amber-500/15 text-amber-300 border-amber-500/30' : 'bg-white/[0.04] text-[var(--text-secondary)] border-[var(--border-subtle)]'}`}
        >
          High: {high}
        </button>
        
        <button
          onClick={() => onSelectSeverity?.('medium')}
          className={`w-auto text-[13px] px-2 py-1 rounded-[8px] border backdrop-blur-sm hover:opacity-90 cursor-pointer transition-colors ${activeSeverity === 'medium' ? 'ring-1 ring-[var(--accent-red)] bg-sky-500/15 text-sky-300 border-sky-500/30' : 'bg-white/[0.04] text-[var(--text-secondary)] border-[var(--border-subtle)]'}`}
        >
          Medium: {medium}
        </button>
        
        <button
          onClick={() => onSelectSeverity?.('low')}
          className={`w-auto text-[13px] px-2 py-1 rounded-[8px] border backdrop-blur-sm hover:opacity-90 cursor-pointer transition-colors ${activeSeverity === 'low' ? 'ring-1 ring-[var(--accent-red)] bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-white/[0.04] text-[var(--text-secondary)] border-[var(--border-subtle)]'}`}
        >
          Low: {low}
        </button>
      </div>
    </div>
  );
}