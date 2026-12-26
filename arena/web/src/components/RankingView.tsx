import { useMemo, useState } from "react";
import {
  CheckSquare,
  Download,
  Filter,
  Play,
  Search,
  ShieldAlert,
  Square,
} from "lucide-react";
import {
  ContextStrip,
  EmptyState,
  GlassCard,
  KpiTile,
  StatusBadge,
} from "./primitives";
import { RankingCandidate } from "../types/studio";

export interface RankingViewProps {
  candidates: RankingCandidate[];
  busy?: boolean;
  onGenerateHarnesses: (selectedSymbols: string[]) => void;
  onRunRank?: () => void;
}

type SortKey = "riskScore" | "complexity" | "symbol" | "language";
type SortDirection = "asc" | "desc";

const HIGH_RISK_THRESHOLD = 70;
const MEDIUM_RISK_THRESHOLD = 40;

function csvEscape(value: string): string {
  if (/[",\n\r]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

function riskBarClass(score: number): string {
  if (score >= HIGH_RISK_THRESHOLD) return "bg-[var(--accent-primary)]";
  if (score >= MEDIUM_RISK_THRESHOLD) return "bg-amber-500";
  return "bg-emerald-500";
}

export function RankingView({
  candidates,
  busy = false,
  onGenerateHarnesses,
  onRunRank,
}: RankingViewProps) {
  const [query, setQuery] = useState("");
  const [languageFilter, setLanguageFilter] = useState<string>("All");
  const [sortKey, setSortKey] = useState<SortKey>("riskScore");
  const [sortDir, setSortDir] = useState<SortDirection>("desc");
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const languages = useMemo<string[]>(() => {
    const seen = new Set<string>();
    for (const candidate of candidates) {
      if (candidate.language) seen.add(candidate.language);
    }
    return Array.from(seen).sort();
  }, [candidates]);

  const filtered = useMemo<RankingCandidate[]>(() => {
    const needle = query.trim().toLowerCase();
    return candidates.filter((candidate) => {
      if (languageFilter !== "All" && candidate.language !== languageFilter) {
        return false;
      }
      if (!needle) return true;
      const haystack = [
        candidate.symbol,
        candidate.file,
        candidate.signature,
        candidate.sink_matches.join(" "),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [candidates, query, languageFilter]);

  const sorted = useMemo<RankingCandidate[]>(() => {
    const direction = sortDir === "asc" ? 1 : -1;
    return [...filtered].sort((a, b) => {
      switch (sortKey) {
        case "riskScore":
          return (a.risk_score - b.risk_score) * direction;
        case "complexity":
          return (a.complexity - b.complexity) * direction;
        case "symbol":
          return a.symbol.localeCompare(b.symbol) * direction;
        case "language":
          return a.language.localeCompare(b.language) * direction;
      }
    });
  }, [filtered, sortKey, sortDir]);

  const activeSelected = useMemo<Set<string>>(() => {
    const known = new Set(candidates.map((candidate) => candidate.symbol));
    return new Set(
      Array.from(selected).filter((symbol) => known.has(symbol))
    );
  }, [selected, candidates]);

  const highRiskCount = useMemo<number>(
    () =>
      candidates.filter(
        (candidate) => candidate.risk_score >= HIGH_RISK_THRESHOLD
      ).length,
    [candidates]
  );

  const reachableCount = useMemo<number>(
    () => candidates.filter((candidate) => candidate.reachable).length,
    [candidates]
  );

  const toggleSymbol = (symbol: string): void => {
    setSelected((previous) => {
      const next = new Set(previous);
      if (next.has(symbol)) {
        next.delete(symbol);
      } else {
        next.add(symbol);
      }
      return next;
    });
  };

  const selectAllFiltered = (): void => {
    setSelected((previous) => {
      const next = new Set(previous);
      for (const candidate of filtered) next.add(candidate.symbol);
      return next;
    });
  };

  const selectTopFive = (): void => {
    const topFive = [...filtered]
      .sort((a, b) => b.risk_score - a.risk_score)
      .slice(0, 5);
    setSelected((previous) => {
      const next = new Set(previous);
      for (const candidate of topFive) next.add(candidate.symbol);
      return next;
    });
  };

  const clearSelection = (): void => {
    setSelected(new Set());
  };

  const requestSort = (key: SortKey): void => {
    if (sortKey === key) {
      setSortDir((previous) => (previous === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir(key === "symbol" || key === "language" ? "asc" : "desc");
    }
  };

  const exportCsv = (): void => {
    const header =
      "symbol,file,line,language,risk_score,complexity,reachable,sinks";
    const rows = sorted.map((candidate) =>
      [
        candidate.symbol,
        candidate.file,
        String(candidate.line),
        candidate.language,
        String(candidate.risk_score),
        String(candidate.complexity),
        candidate.reachable ? "true" : "false",
        candidate.sink_matches.join(";"),
      ]
        .map(csvEscape)
        .join(",")
    );
    const blob = new Blob([[header, ...rows].join("\n")], {
      type: "text/csv;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "ranking.csv";
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const sortIndicator = (key: SortKey): string => {
    if (sortKey !== key) return "";
    return sortDir === "asc" ? " (asc)" : " (desc)";
  };

  const selectedCount = activeSelected.size;

  if (candidates.length === 0) {
    return (
      <div className="flex flex-col gap-4">
        <ContextStrip
          items={[
            { label: "Candidates", value: "0" },
            { label: "Selected", value: "0" },
            { label: "High Risk (>=70)", value: "0" },
            { label: "Reachable", value: "0" },
          ]}
        />
        <EmptyState
          title="No ranked candidates yet"
          description="Scan and rank your source tree to surface harness candidates, risk scores, and sink matches."
          action={
            onRunRank ? (
              <button
                type="button"
                onClick={onRunRank}
                disabled={busy}
                className="inline-flex items-center gap-2 rounded-md bg-[var(--accent-primary)] px-4 py-2 text-sm font-medium text-white transition-opacity disabled:opacity-50"
              >
                <Play className="h-4 w-4" />
                Scan &amp; Rank Source
              </button>
            ) : undefined
          }
        />
      </div>
    );
  }

  const sortButtonClass =
    "inline-flex items-center gap-1 font-medium hover:text-white transition-colors";

  return (
    <div className="flex flex-col gap-4">
      <ContextStrip
        items={[
          { label: "Candidates", value: String(candidates.length) },
          { label: "Selected", value: String(selectedCount) },
          { label: "High Risk (>=70)", value: String(highRiskCount) },
          { label: "Reachable", value: String(reachableCount) },
        ]}
      />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <KpiTile label="Ranked Functions" value={String(candidates.length)} />
        <KpiTile label="High Risk" value={String(highRiskCount)} />
        <KpiTile label="Reachable" value={String(reachableCount)} />
        <KpiTile label="Selected for Synth" value={String(selectedCount)} />
      </div>

      <GlassCard>
        <div className="flex flex-col gap-3">
          <div className="flex items-center gap-2 text-sm font-medium">
            <Filter className="h-4 w-4" />
            Ranking Controls
          </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="arena-glass-pill text-[11px] text-[var(--text-secondary)] px-2.5 py-0.5 rounded-full">Taint Reachability</span>
          <span className="arena-glass-pill text-[11px] text-[var(--text-secondary)] px-2.5 py-0.5 rounded-full">Parser Boundary</span>
          <span className="arena-glass-pill text-[11px] text-[var(--text-secondary)] px-2.5 py-0.5 rounded-full">Concurrency Hazard</span>
          <span className="arena-glass-pill text-[11px] text-[var(--text-secondary)] px-2.5 py-0.5 rounded-full">Call-Depth Centrality</span>
        </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-56 flex-1">
              <Search className="pointer-events-none absolute left-2 top-1/2 h-4 w-4 -translate-y-1/2 opacity-60" />
              <input
                type="text"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search symbol, file, signature, or sink"
                className="w-full rounded-md border border-white/10 bg-white/5 py-1.5 pl-8 pr-3 text-sm outline-none placeholder:text-white/40 focus:border-[var(--accent-primary)]"
              />
            </div>
            <button
              type="button"
              onClick={selectTopFive}
              className="rounded-md border border-white/10 bg-white/5 px-3 py-1.5 text-sm hover:bg-white/10"
            >
              Select Top 5
            </button>
            <button
              type="button"
              onClick={selectAllFiltered}
              className="rounded-md border border-white/10 bg-white/5 px-3 py-1.5 text-sm hover:bg-white/10"
            >
              Select All
            </button>
            <button
              type="button"
              onClick={clearSelection}
              className="rounded-md border border-white/10 bg-white/5 px-3 py-1.5 text-sm hover:bg-white/10"
            >
              Clear
            </button>
            <button
              type="button"
              onClick={exportCsv}
              className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/5 px-3 py-1.5 text-sm hover:bg-white/10"
            >
              <Download className="h-4 w-4" />
              Export CSV
            </button>
            <button
              type="button"
              onClick={() => onGenerateHarnesses(Array.from(activeSelected))}
              disabled={busy || selectedCount === 0}
              className="inline-flex items-center gap-2 rounded-md bg-[var(--accent-primary)] px-3 py-1.5 text-sm font-medium text-white transition-opacity disabled:opacity-50"
            >
              <ShieldAlert className="h-4 w-4" />
              Generate Harnesses ({selectedCount})
            </button>
          </div>

          <div className="flex flex-wrap gap-2">
            {["All", ...languages].map((language: string) => {
              const active = languageFilter === language;
              return (
                <button
                  key={language}
                  type="button"
                  onClick={() => setLanguageFilter(language)}
                  className={`rounded-full border px-3 py-1 text-xs transition-colors ${
                    active
                      ? "border-[var(--accent-primary)] bg-[var(--accent-primary)]/20 text-white"
                      : "border-white/10 bg-white/5 text-white/70 hover:bg-white/10"
                  }`}
                >
                  {language}
                </button>
              );
            })}
          </div>
        </div>
      </GlassCard>

      <GlassCard>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-white/10 text-xs uppercase text-white/50">
              <tr>
                <th className="px-3 py-2">
                  <span className="sr-only">Select</span>
                </th>
                <th className="px-3 py-2">
                  <button
                    type="button"
                    className={sortButtonClass}
                    onClick={() => requestSort("symbol")}
                  >
                    Symbol{sortIndicator("symbol")}
                  </button>
                </th>
                <th className="px-3 py-2">
                  <button
                    type="button"
                    className={sortButtonClass}
                    onClick={() => requestSort("language")}
                  >
                    Language{sortIndicator("language")}
                  </button>
                </th>
                <th className="px-3 py-2">
                  <button
                    type="button"
                    className={sortButtonClass}
                    onClick={() => requestSort("riskScore")}
                  >
                    Risk{sortIndicator("riskScore")}
                  </button>
                </th>
                <th className="px-3 py-2">
                  <button
                    type="button"
                    className={sortButtonClass}
                    onClick={() => requestSort("complexity")}
                  >
                    Complexity{sortIndicator("complexity")}
                  </button>
                </th>
                <th className="px-3 py-2">Reachable</th>
                <th className="px-3 py-2">Sinks</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((candidate) => {
                const isSelected = activeSelected.has(candidate.symbol);
                return (
                  <tr
                    key={`${candidate.file}:${candidate.line}:${candidate.symbol}`}
                    className="border-b border-white/5 hover:bg-white/5"
                  >
                    <td className="px-3 py-2">
                      <button
                        type="button"
                        aria-label={`Toggle ${candidate.symbol}`}
                        onClick={() => toggleSymbol(candidate.symbol)}
                        className="text-white/70 hover:text-white"
                      >
                        {isSelected ? (
                          <CheckSquare className="h-4 w-4" />
                        ) : (
                          <Square className="h-4 w-4" />
                        )}
                      </button>
                    </td>
                    <td className="px-3 py-2">
                      <div className="font-mono text-xs">{candidate.symbol}</div>
                      <div className="text-xs text-white/50">
                        {candidate.file}:{candidate.line}
                      </div>
                      {candidate.summary ? (
                        <div className="text-xs text-white/40">
                          {candidate.summary}
                        </div>
                      ) : null}
                    </td>
                    <td className="px-3 py-2">{candidate.language}</td>
                    <td className="px-3 py-2">
                      <div className="flex items-center gap-2">
                        <span className="w-8 tabular-nums">
                          {candidate.risk_score}
                        </span>
                        <div className="h-1.5 w-24 overflow-hidden rounded-full bg-white/10">
                          <div
                            className={`h-full ${riskBarClass(candidate.risk_score)}`}
                            style={{
                              width: `${Math.max(0, Math.min(100, candidate.risk_score))}%`,
                            }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2 tabular-nums">
                      {candidate.complexity}
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge tone={candidate.reachable ? "ok" : "neutral"}>
                        {candidate.reachable ? "Reachable" : "Unreachable"}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2 text-xs text-white/70">
                      {candidate.sink_matches.join(", ")}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </GlassCard>
    </div>
  );
}