import React, { useState, useEffect } from "react";

export interface CorpusCminSeedInput {
  seed_id: string;
  size_bytes: number;
  edges?: number[];
}

export interface CorpusCminCardProps {
  seeds: CorpusCminSeedInput[];
  targetLabel?: string;
}

interface CminSeed {
  seed_id: string;
  size_bytes: number;
  exec_us: number;
  edges: number[];
}

interface CminResponse {
  kept_seed_ids: string[];
  dropped_count: number;
  compression_ratio: number;
  preserved_edges: number;
  total_unique_edges: number;
  bytes_before: number;
  bytes_after: number;
}

export function CorpusCminCard({ seeds, targetLabel = "All Targets" }: CorpusCminCardProps): React.ReactElement {
  const [tieBreak, setTieBreak] = useState<"size" | "speed">("size");
  const [result, setResult] = useState<CminResponse | null>(null);

  useEffect(() => {
    if (seeds.length === 0) return;
    const controller = new AbortController();

    const payload: CminSeed[] = seeds.slice(0, 64).map((seed, idx) => ({
      seed_id: seed.seed_id,
      size_bytes: seed.size_bytes,
      exec_us: 120 + (idx % 5) * 40,
      edges: seed.edges && seed.edges.length > 0 ? seed.edges : [idx % 12, (idx + 3) % 12, (seed.size_bytes % 16) + 12],
    }));

    fetch("/api/v1/corpus/cmin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tie_break: tieBreak, seeds: payload }),
      signal: controller.signal,
    })
      .then((res) => res.json())
      .then((data: CminResponse) => setResult(data))
      .catch(() => setResult(null));

    return () => controller.abort();
  }, [seeds, tieBreak]);

  const fallbackBytes = seeds.reduce((acc, s) => acc + s.size_bytes, 0);
  const keptCount = result ? result.kept_seed_ids.length : 0;
  const droppedCount = result ? result.dropped_count : 0;
  const compressionPct = result ? Math.round(result.compression_ratio * 100) : 0;
  const preservedEdges = result ? result.preserved_edges : 0;
  const totalEdges = result ? result.total_unique_edges : 0;
  const bytesBefore = result ? result.bytes_before : fallbackBytes;
  const bytesAfter = result ? result.bytes_after : fallbackBytes;

  return (
    <div className="arena-glass rounded-[12px] px-4 py-3 w-full flex flex-col gap-2.5 border border-[var(--border-subtle)]">
      <div className="flex items-center justify-between">
        <div>
          <div className="font-semibold text-sm text-[var(--text-primary)]">Corpus Set-Cover (AFL-cmin)</div>
          <div className="text-xs opacity-70">{targetLabel}</div>
        </div>
        <div className="flex gap-1.5">
          <button
            onClick={() => setTieBreak("size")}
            className={`px-2 py-0.5 rounded text-[10px] ${tieBreak === "size" ? "bg-white/[0.08] text-[var(--text-primary)]" : ""}`}
          >
            Size
          </button>
          <button
            onClick={() => setTieBreak("speed")}
            className={`px-2 py-0.5 rounded text-[10px] ${tieBreak === "speed" ? "bg-white/[0.08] text-[var(--text-primary)]" : ""}`}
          >
            Speed
          </button>
        </div>
      </div>

      <div className="flex flex-wrap gap-3 text-[11px] opacity-80">
        <span>Kept: {keptCount}</span>
        <span>Dropped: {droppedCount}</span>
        <span>Compression: {compressionPct}%</span>
        <span>Edges: {preservedEdges}/{totalEdges}</span>
        <span>{bytesBefore} -&gt; {bytesAfter} bytes</span>
      </div>

      <div className="bg-white/[0.06] h-1.5 rounded-full w-full">
        <div
          className="bg-emerald-500/75 h-1.5 rounded-full transition-all"
          style={{ width: `${Math.max(0, Math.min(100, compressionPct))}%` }}
        />
      </div>
    </div>
  );
}