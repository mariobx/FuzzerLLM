import React, { useEffect, useMemo, useRef, useState } from "react";
import EChartBox from "../components/EChartBox";
import type * as echarts from "echarts";
import {
  fetchCorpus,
  injectSeed,
  minimizeCorpus,
  fetchDict,
  saveDict,
  fetchCorpusEnergy,
  synthesizeBranchSeeds,
} from "../lib/api";
import type {
  TargetSpec,
  SeedEntry,
  CorpusMinimizeResult,
} from "../types/protocol";
import type {
  CorpusEnergyReport,
  SeedEnergyEntry,
  BranchSeedsReport,
} from "../lib/api";

const PAGE_SIZE = 25;
const MAX_INJECT_BYTES = 2 * 1024 * 1024;
const PREVIEW_CHARS = 64;

interface Toast {
  id: number;
  kind: "success" | "error" | "info";
  message: string;
}

interface CorpusSyncEvent {
  from_lane?: string;
  to_lane?: string;
  from_target?: string;
  to_target?: string;
  seeds_added?: number;
  seeds_total?: number;
  seeds_copied?: number;
  ts_ms?: number;
  [key: string]: unknown;
}

interface FlowRow {
  source: string;
  target: string;
  value: number;
}

function sha256Prefix(sha256: string): string {
  if (!sha256) return "";
  return sha256.slice(0, 12);
}

function safeAsciiPreview(text: string, max: number): string {
  const slice = text.slice(0, max);
  const out: string[] = [];
  for (const ch of slice) {
    const code = ch.charCodeAt(0);
    if (code >= 32 && code < 127) {
      out.push(ch);
    } else {
      out.push(".");
    }
  }
  const result = out.join("");
  return text.length > max ? `${result}…` : result;
}

function entropyColor(entropy: number): string {
  if (entropy < 3.5) return "#22d3ee";
  if (entropy < 6.0) return "#10b981";
  return "#ff1e38";
}

function entropyLabel(entropy: number): string {
  return entropy.toFixed(2);
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return `${n}`;
}

function bytesToB64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...Array.from(bytes.subarray(i, i + chunk)));
  }
  return btoa(binary);
}

export interface CorpusWorkbenchProps {
  targets: TargetSpec[];
  isReplay: boolean;
}

const CorpusWorkbench: React.FC<CorpusWorkbenchProps> = ({ targets, isReplay }) => {
  const target = targets[0] ?? null;

  const [selectedTargetId, setSelectedTargetId] = useState<string>(
    target?.target_id ?? ""
  );
  const [seeds, setSeeds] = useState<SeedEntry[]>([]);
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [dictContent, setDictContent] = useState("");
  const [dictError, setDictError] = useState<string | null>(null);
  const [dictSaved, setDictSaved] = useState(false);

  const [injectText, setInjectText] = useState("");
  const [injectName, setInjectName] = useState("injected_seed.txt");
  const [injecting, setInjecting] = useState(false);

  const [minimizeState, setMinimizeState] = useState<{
    status: "idle" | "running";
    before: number;
    after: number;
    reduction: number;
  }>({ status: "idle", before: 0, after: 0, reduction: 0 });

  const [toasts, setToasts] = useState<Toast[]>([]);

  const [syncEvents, setSyncEvents] = useState<CorpusSyncEvent[]>([]);
  const [flowRows, setFlowRows] = useState<FlowRow[]>([]);

  const [energyReport, setEnergyReport] = useState<CorpusEnergyReport | null>(null);
  const [energyLoading, setEnergyLoading] = useState(false);
  const [energyError, setEnergyError] = useState<string | null>(null);

  const [branchSeedsLoading, setBranchSeedsLoading] = useState(false);
  const [branchSeedsReport, setBranchSeedsReport] = useState<BranchSeedsReport | null>(null);
  const [branchSeedsError, setBranchSeedsError] = useState<string | null>(null);

  const activeTarget = useMemo(
    () => targets.find((t) => t.target_id === selectedTargetId) ?? null,
    [targets, selectedTargetId]
  );

  const toastIdRef = useRef(0);

  function toast(kind: Toast["kind"], message: string): void {
    const id = ++toastIdRef.current;
    setToasts((prev) => [...prev, { id, kind, message }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  }

  async function loadSeeds(targetId: string, pg: number): Promise<void> {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchCorpus(targetId, pg * PAGE_SIZE, PAGE_SIZE);
      setSeeds(res.seeds);
      setTotal(res.total);
      setPage(pg);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load corpus");
      setSeeds([]);
    } finally {
      setLoading(false);
    }
  }

  async function loadDict(targetId: string): Promise<void> {
    try {
      const res = await fetchDict(targetId);
      setDictContent(res.content ?? "");
      setDictError(null);
      setDictSaved(false);
    } catch {
      /* ignore */
    }
  }

  async function handleRankEnergy(): Promise<void> {
    if (!activeTarget) return;
    setEnergyLoading(true);
    setEnergyError(null);
    try {
      const report = await fetchCorpusEnergy(activeTarget.target_id);
      setEnergyReport(report);
    } catch (err) {
      setEnergyError(err instanceof Error ? err.message : "Energy ranking failed");
      setEnergyReport(null);
    } finally {
      setEnergyLoading(false);
    }
  }

  async function handleSynthesizeBranchSeeds(): Promise<void> {
    if (!activeTarget) return;
    setBranchSeedsLoading(true);
    setBranchSeedsError(null);
    try {
      const rep = await synthesizeBranchSeeds(activeTarget.target_id, 32);
      setBranchSeedsReport(rep);
      await loadSeeds(activeTarget.target_id, 0);
    } catch (err) {
      setBranchSeedsError(err instanceof Error ? err.message : "Branch seed synthesis failed");
      setBranchSeedsReport(null);
    } finally {
      setBranchSeedsLoading(false);
    }
  }

  useEffect(() => {
    if (targets.length > 0 && !targets.some((t) => t.target_id === selectedTargetId)) {
      setSelectedTargetId(targets[0].target_id);
    }
  }, [targets, selectedTargetId]);

  useEffect(() => {
    if (!activeTarget) return;
    setMinimizeState((prev) => ({ ...prev, status: "idle" }));
    loadSeeds(activeTarget.target_id, 0);
    loadDict(activeTarget.target_id);
  }, [activeTarget]);

  function validateDict(content: string): string | null {
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (trimmed === "" || trimmed.startsWith("#")) continue;
      if (!/^[\w."'\[\]-]+=/.test(trimmed)) {
        return `Line ${i + 1}: expected "# comment" or key="token"`;
      }
    }
    return null;
  }

  async function handleSaveDict(): Promise<void> {
    if (!activeTarget) return;
    const validationError = validateDict(dictContent);
    if (validationError) {
      setDictError(validationError);
      return;
    }
    setDictError(null);
    try {
      await saveDict(activeTarget.target_id, dictContent);
      setDictSaved(true);
      toast("success", "Dict saved & applied");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Save failed";
      setDictError(msg);
      toast("error", msg);
    }
  }

  function handleMinimize(): void {
    if (!activeTarget || minimizeState.status === "running") return;
    const before = seeds.length > 0 ? total : 0;
    setMinimizeState((prev) => ({ ...prev, status: "running", before }));
    minimizeCorpus(activeTarget.target_id)
      .then((res: CorpusMinimizeResult) => {
        const stats = res.stats;
        const after = stats?.after_count ?? res.after_count ?? res.minimized_count ?? 0;
        const beforeCount = stats?.before_count ?? res.before_count ?? before;
        const reduction = beforeCount > 0 ? Math.round(((beforeCount - after) / beforeCount) * 100) : 0;
        setMinimizeState({
          status: "idle",
          before: beforeCount,
          after,
          reduction: Math.max(0, Math.min(100, reduction)),
        });
        toast("success", `Corpus minimized: ${beforeCount} -> ${after}`);
        loadSeeds(activeTarget.target_id, 0);
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : "Minimize failed";
        setMinimizeState((prev) => ({ ...prev, status: "idle" }));
        toast("error", msg);
      });
  }

  function handleInject(): void {
    if (!activeTarget) return;
    const trimmed = injectText.trim();
    if (trimmed.length === 0) {
      toast("error", "Inject: empty input");
      return;
    }
    const bytes = new TextEncoder().encode(trimmed);
    if (bytes.length > MAX_INJECT_BYTES) {
      toast("error", `Inject: exceeds ${formatBytes(MAX_INJECT_BYTES)}`);
      return;
    }
    if (!injectName.trim()) {
      toast("error", "Inject: filename required");
      return;
    }
    setInjecting(true);
    injectSeed(activeTarget.target_id, injectName.trim(), bytesToB64(bytes))
      .then(() => {
        toast("success", `Injected ${injectName.trim()} (${formatBytes(bytes.length)})`);
        setInjectText("");
        loadSeeds(activeTarget.target_id, 0);
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : "Inject failed";
        toast("error", msg);
      })
      .finally(() => {
        setInjecting(false);
      });
  }

  function handleDrop(event: React.DragEvent<HTMLDivElement>): void {
    event.preventDefault();
    const files = event.dataTransfer.files;
    if (!files || files.length === 0 || !activeTarget) return;
    const file = files[0];
    const reader = new FileReader();
    reader.onload = (): void => {
      const result = reader.result;
      if (typeof result !== "string") return;
      if (result.length > MAX_INJECT_BYTES) {
        toast("error", `File exceeds ${formatBytes(MAX_INJECT_BYTES)}`);
        return;
      }
      setInjectName(file.name);
      setInjectText(result);
      toast("info", `Loaded ${file.name} into injector`);
    };
    reader.onerror = (): void => {
      toast("error", "Failed to read dropped file");
    };
    reader.readAsText(file);
  }

  function handleDragOver(event: React.DragEvent<HTMLDivElement>): void {
    event.preventDefault();
  }

  useEffect(() => {
    const handler = (event: Event): void => {
      const payload = (event as CustomEvent).detail as CorpusSyncEvent;
      if (!payload || typeof payload !== "object") return;
      setSyncEvents((prev) => [payload, ...prev].slice(0, 50));
    };
    if (typeof document !== "undefined") {
      document.addEventListener("corpus_sync_event", handler);
      return () => document.removeEventListener("corpus_sync_event", handler);
    }
  }, []);

  useEffect(() => {
    const aggregated = new Map<string, number>();
    for (const ev of syncEvents) {
      const from =
        (ev.from_lane ?? ev.from_target ?? "source") as string;
      const to = (ev.to_lane ?? ev.to_target ?? "target") as string;
      const added =
        typeof (ev as { seeds_copied?: number }).seeds_copied === "number"
          ? (ev as { seeds_copied?: number }).seeds_copied!
          : typeof ev.seeds_added === "number"
          ? ev.seeds_added
          : 0;
      const key = `${from} -> ${to}`;
      aggregated.set(key, (aggregated.get(key) ?? 0) + added);
    }
    const rows: FlowRow[] = [];
    for (const [key, value] of aggregated) {
      const sep = key.indexOf(" -> ");
      rows.push({
        source: sep >= 0 ? key.slice(0, sep) : key,
        target: sep >= 0 ? key.slice(sep + 4) : "",
        value,
      });
    }
    setFlowRows(rows);
  }, [syncEvents]);

  const sankeyOption = useMemo<echarts.EChartsOption>(() => {
    const nodeNames = new Set<string>();
    for (const row of flowRows) {
      nodeNames.add(row.source);
      nodeNames.add(row.target);
    }
    const nodes = Array.from(nodeNames).map((name) => ({ name }));
    return {
      tooltip: { trigger: "item" },
      series: [
        {
          type: "sankey",
          layout: "none",
          layoutIterations: 0,
          nodeAlign: "left",
          emphasis: { focus: "adjacency" },
          nodeWidth: 20,
          data: nodes,
          links: flowRows.map((r) => ({ source: r.source, target: r.target, value: r.value })),
        },
      ],
    } as const;
  }, [flowRows]);

  const barOption = useMemo<echarts.EChartsOption>(() => {
    return {
      tooltip: { trigger: "axis" },
      xAxis: {
        type: "category",
        data: flowRows.map((r) => `${r.source} → ${r.target}`),
      },
      yAxis: { type: "value", minInterval: 0 },
      series: [
        {
          type: "bar",
          name: "seeds",
          data: flowRows.map((r) => r.value),
          itemStyle: { color: "#dc2626", borderRadius: [3, 3, 0, 0] },
        },
      ],
    } as const;
  }, [flowRows]);

  const pageCount = Math.max(0, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="p-4 text-slate-100">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <label className="text-sm text-slate-400" htmlFor="corpus-target">
            Target
          </label>
          <select
            id="corpus-target"
            value={selectedTargetId}
            onChange={(e) => setSelectedTargetId(e.target.value)}
            className="rounded-md border border-slate-600 bg-[#0b0b0f] px-3 py-1.5 text-sm focus:border-[#ff1e38] focus:outline-none"
            disabled={isReplay}
          >
            {targets.map((t) => (
              <option key={t.target_id} value={t.target_id}>
                {t.lane_id} ({t.language})
              </option>
            ))}
          </select>
          <span className="rounded-full bg-[#1c1c26] px-3 py-1 text-xs text-slate-300">
            {seeds.length} seeds
          </span>
        </div>
        <div>
          <button
            type="button"
            onClick={handleMinimize}
            disabled={minimizeState.status === "running" || isReplay || !activeTarget}
            className="rounded-md bg-[#ff1e38] px-4 py-2 text-sm font-semibold text-white transition hover:bg-[#dc2626] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {minimizeState.status === "running"
              ? "Minimizing…"
              : "Minimize Corpus (-merge=1 / cmin)"}
          </button>
        </div>
      </div>

      {minimizeState.status === "idle" && minimizeState.before > 0 && (
        <div className="mb-4 rounded-md border border-[#10b981]/40 bg-[#10b981]/10 px-4 py-2 text-sm text-[#10b981]">
          {minimizeState.before} → {minimizeState.after} (−{minimizeState.reduction}%)
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* LEFT: Seed Browser + Injector */}
        <div className="flex flex-col gap-4">
          <div
            onDrop={handleDrop}
            onDragOver={handleDragOver}
            className="rounded-lg border border-dashed border-slate-600 bg-[#1c1c26]/40 p-4"
          >
            <h2 className="mb-2 text-sm font-semibold text-slate-200">
              Live Seed Injector
            </h2>
            <p className="mb-3 text-xs text-slate-400">
              Drag a file here or paste raw text / hex. Max {formatBytes(MAX_INJECT_BYTES)}.
              Injected seeds go straight into running fuzzers.
            </p>
            <input
              type="text"
              value={injectName}
              onChange={(e) => setInjectName(e.target.value)}
              placeholder="seed filename"
              className="mb-2 w-full rounded-md border border-slate-600 bg-[#0b0b0f] px-3 py-1.5 text-sm focus:border-[#ff1e38] focus:outline-none"
            />
            <textarea
              value={injectText}
              onChange={(e) => setInjectText(e.target.value)}
              placeholder="# comment or raw bytes / hex payload…"
              rows={4}
              className="mb-2 w-full resize-none rounded-md border border-slate-600 bg-[#0b0b0f] px-3 py-2 font-mono text-xs focus:border-[#ff1e38] focus:outline-none"
            />
            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-400">
                {formatBytes(new TextEncoder().encode(injectText.trim()).length)} /{" "}
                {formatBytes(MAX_INJECT_BYTES)}
              </span>
              <button
                type="button"
                onClick={handleInject}
                disabled={injecting || isReplay || !activeTarget}
                className="rounded-md bg-[#dc2626] px-4 py-1.5 text-sm font-medium text-white transition hover:bg-[#ff1e38] disabled:cursor-not-allowed disabled:opacity-40"
              >
                {injecting ? "Injecting…" : "Inject Seed"}
              </button>
            </div>
          </div>

          <div className="rounded-lg border border-slate-700 bg-[#1c1c26]/40">
            <div className="flex items-center justify-between border-b border-slate-700 px-4 py-2">
              <h2 className="text-sm font-semibold text-slate-200">Seed Browser</h2>
              <span className="text-xs text-slate-400">
                {seeds.length} / {formatCount(total)}
              </span>
            </div>

            {error && (
              <div className="border-b border-slate-700 px-4 py-3 text-sm text-amber-300">
                {error}
              </div>
            )}

            <div className="max-h-[420px] overflow-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="sticky top-0 bg-[#1c1c26]/95 text-slate-400">
                  <tr>
                    <th className="px-4 py-2 font-medium">Filename</th>
                    <th className="px-4 py-2 font-medium">Lane</th>
                    <th className="px-4 py-2 font-medium">Size</th>
                    <th className="px-4 py-2 font-medium">Entropy</th>
                    <th className="px-4 py-2 font-medium">SHA-256</th>
                    <th className="px-4 py-2 font-medium">Preview</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-700/60">
                  {loading && seeds.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                        Loading seeds…
                      </td>
                    </tr>
                  ) : seeds.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                        No seeds to display.
                      </td>
                    </tr>
                  ) : (
                    seeds.map((seed) => {
                      const seedSize = seed.size_bytes ?? seed.bytes ?? 0;
                      const entropyValue =
                        typeof seed.entropy === "number"
                          ? Math.min(8, seed.entropy)
                          : seedSize > 0
                          ? Math.min(8, (seed.covered_lines / 8) * 8)
                          : 0;
                      return (
                        <tr key={seed.id} className="hover:bg-slate-700/30">
                          <td className="px-4 py-2 font-mono text-slate-200">
                            {seed.filename ?? seed.name ?? seed.id}
                          </td>
                          <td className="px-4 py-2">
                            <span className="rounded bg-[#ff1e38]/20 px-2 py-0.5 text-[10px] text-[#ff1e38]">
                              {seed.lane_id ?? "seed"}
                            </span>
                          </td>
                          <td className="px-4 py-2 text-slate-300">
                            {formatBytes(seedSize)}
                          </td>
                          <td className="px-4 py-2">
                            <div className="flex items-center gap-2">
                              <div className="h-1.5 w-20 overflow-hidden rounded-full bg-slate-700">
                                <div
                                  className="h-full rounded-full"
                                  style={{
                                    width: `${(entropyValue / 8) * 100}%`,
                                    backgroundColor: entropyColor(entropyValue),
                                  }}
                                />
                              </div>
                              <span
                                className="text-[10px]"
                                style={{ color: entropyColor(entropyValue) }}
                              >
                                {entropyLabel(entropyValue)}
                              </span>
                            </div>
                          </td>
                          <td className="px-4 py-2 font-mono text-slate-400">
                            {sha256Prefix(seed.sha256)}
                          </td>
                          <td className="px-4 py-2 font-mono text-slate-500">
                            {safeAsciiPreview(seed.preview_ascii ?? seed.preview ?? "", PREVIEW_CHARS)}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            <div className="flex items-center justify-between border-t border-slate-700 px-4 py-2">
              <button
                type="button"
                onClick={() => loadSeeds(activeTarget!.target_id, Math.max(0, page - 1))}
                disabled={page <= 0 || loading}
                className="rounded-md border border-slate-600 px-3 py-1 text-xs hover:bg-slate-700 disabled:opacity-40"
              >
                ← Prev
              </button>
              <span className="text-xs text-slate-400">
                Page {page + 1} of {pageCount}
              </span>
              <button
                type="button"
                onClick={() => loadSeeds(activeTarget!.target_id, Math.min(pageCount - 1, page + 1))}
                disabled={page >= pageCount - 1 || loading}
                className="rounded-md border border-slate-600 px-3 py-1 text-xs hover:bg-slate-700 disabled:opacity-40"
              >
                Next →
              </button>
            </div>
          </div>
        </div>

        {/* RIGHT: Dict Editor + Ensemble Sync + Energy Ranker */}
        <div className="flex flex-col gap-4">
          <div className="rounded-lg border border-slate-700 bg-[#1c1c26]/40">
            <div className="flex items-center justify-between border-b border-slate-700 px-4 py-2">
              <h2 className="text-sm font-semibold text-slate-200">
                Live <code className="text-[#ff1e38]">fuzz.dict</code> Editor
              </h2>
              <span className="text-xs text-slate-400">
                {dictContent.split(/\r?\n/).length} lines
              </span>
            </div>
            <div className="flex">
              <div className="select-none bg-[#0b0b0f]/70 px-2 py-3 text-right font-mono text-xs text-slate-600">
                {dictContent
                  .split(/\r?\n/)
                  .map((_, i) => i + 1)
                  .join("\n")}
              </div>
              <div className="relative flex-1">
                <textarea
                  value={dictContent}
                  onChange={(e) => {
                    setDictContent(e.target.value);
                    setDictSaved(false);
                  }}
                  spellCheck={false}
                  placeholder="# comment or key=&quot;token&quot;"
                  className="h-[320px] w-full resize-none border-0 bg-[#0b0b0f] px-3 py-3 font-mono text-xs text-slate-100 focus:outline-none"
                />
              </div>
            </div>
            <div className="border-t border-slate-700 px-4 py-2">
              {dictError ? (
                <p className="mb-2 text-xs text-amber-300">{dictError}</p>
              ) : dictSaved ? (
                <p className="mb-2 text-xs text-[#10b981]">Saved &amp; applied.</p>
              ) : null}
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-500">
                  Use {"# comment"} or {"key=&quot;token&quot;"} syntax
                </span>
                <button
                  type="button"
                  onClick={handleSaveDict}
                  disabled={!activeTarget || isReplay}
                  className="rounded-md bg-[#10b981] px-4 py-1.5 text-sm font-medium text-white transition hover:bg-[#22d3ee] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Save &amp; Apply Dict
                </button>
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-700 bg-[#1c1c26]/40">
            <div className="flex items-center justify-between border-b border-slate-700 px-4 py-2">
              <h2 className="text-sm font-semibold text-slate-200">
                Live Ensemble Corpus Sync
              </h2>
              <span className="flex items-center gap-1.5 text-xs text-slate-400">
                <span
                  className="inline-block h-2 w-2 rounded-full"
                  style={{ backgroundColor: "#10b981" }}
                />
                synced
              </span>
            </div>

            <div className="grid grid-cols-1 gap-3 p-4 md:grid-cols-2">
              <div>
                <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">
                  Transfer Feed
                </h3>
                <div className="max-h-48 overflow-auto">
                  {syncEvents.length === 0 ? (
                    <p className="text-xs text-slate-500">Awaiting sync events…</p>
                  ) : (
                    <ul className="divide-y divide-slate-700/60 text-xs">
                      {syncEvents.map((ev, idx) => {
                        const from =
                          (ev.from_lane ?? ev.from_target ?? "source") as string;
                        const to = (ev.to_lane ?? ev.to_target ?? "target") as string;
                        const added =
                          typeof (ev as { seeds_copied?: number }).seeds_copied === "number"
                            ? (ev as { seeds_copied?: number }).seeds_copied!
                            : typeof ev.seeds_added === "number"
                            ? ev.seeds_added
                            : 0;
                        return (
                          <li key={`${idx}-${ev.ts_ms ?? idx}`} className="py-1.5">
                            <span className="text-slate-300">
                              {from} → {to}
                            </span>
                            <span className="ml-2 text-[#10b981]">+{added} seeds</span>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </div>
              <div>
                <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">
                  Cross-Lane Flow
                </h3>
                {flowRows.length === 0 ? (
                  <p className="text-xs text-slate-500">No flow data yet.</p>
                ) : (
                  <EChartBox option={sankeyOption} height={190} />
                )}
              </div>
            </div>

            <div className="border-t border-slate-700 px-4 py-3">
              <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">
                Flow Volume by Lane
              </h3>
              <EChartBox option={barOption} height={180} />
            </div>
          </div>

          <div className="rounded-lg border border-slate-700 bg-[#1c1c26]/40">
            <div className="flex items-center justify-between border-b border-slate-700 px-4 py-2">
              <h2 className="text-sm font-semibold text-slate-200">
                Entropic Seed Energy Ranker (AFLFast)
              </h2>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleRankEnergy}
                  disabled={!activeTarget || energyLoading}
                  className="rounded-md bg-[#ff1e38] px-4 py-1.5 text-sm font-semibold text-white transition hover:bg-[#dc2626] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {energyLoading ? "Ranking…" : "Rank Seed Energy"}
                </button>
                <button
                  type="button"
                  onClick={handleSynthesizeBranchSeeds}
                  disabled={!activeTarget || branchSeedsLoading || isReplay}
                  className="rounded-md bg-[#10b981] px-4 py-1.5 text-sm font-semibold text-white transition hover:bg-[#22d3ee] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {branchSeedsLoading ? "Synthesizing…" : "Synthesize Branch Seeds"}
                </button>
              </div>
            </div>

            {branchSeedsError && (
              <div className="border-b border-slate-700 px-4 py-3 text-sm text-amber-300">
                {branchSeedsError}
              </div>
            )}

            {branchSeedsReport && (
              <div className="border-b border-slate-700 px-4 py-2">
                <span className="inline-flex items-center gap-1.5 rounded-full border border-[#10b981]/40 bg-[#10b981]/10 px-3 py-1 text-xs text-[#10b981]">
                  {branchSeedsReport.constraints_found} constraints →{" "}
                  {branchSeedsReport.seeds_written} seeds added
                </span>
              </div>
            )}

            {energyError && (
              <div className="border-b border-slate-700 px-4 py-3 text-sm text-amber-300">
                {energyError}
              </div>
            )}

            {energyReport && (
              <>
                <div className="grid grid-cols-2 gap-3 p-4 md:grid-cols-4">
                  <div className="rounded-md border border-slate-700 bg-[#0b0b0f]/60 px-3 py-2">
                    <div className="text-xs text-slate-400">Unique</div>
                    <div className="text-lg font-semibold text-slate-100">
                      {energyReport.unique_seeds}
                    </div>
                  </div>
                  <div className="rounded-md border border-slate-700 bg-[#0b0b0f]/60 px-3 py-2">
                    <div className="text-xs text-slate-400">Duplicates</div>
                    <div className="text-lg font-semibold text-slate-100">
                      {energyReport.duplicate_seeds}
                    </div>
                  </div>
                  <div className="rounded-md border border-[#10b981]/40 bg-[#10b981]/10 px-3 py-2">
                    <div className="text-xs text-[#10b981]">HOT</div>
                    <div className="text-lg font-semibold text-[#10b981]">
                      {energyReport.hot_count}
                    </div>
                  </div>
                  <div className="rounded-md border border-[#ff1e38]/40 bg-[#ff1e38]/10 px-3 py-2">
                    <div className="text-xs text-[#ff1e38]">PRUNE</div>
                    <div className="text-lg font-semibold text-[#ff1e38]">
                      {energyReport.prune_count}
                    </div>
                  </div>
                </div>

                <div className="max-h-[360px] overflow-auto px-4 pb-4">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead className="sticky top-0 bg-[#1c1c26]/95 text-slate-400">
                      <tr>
                        <th className="px-3 py-2 font-medium">Filename</th>
                        <th className="px-3 py-2 font-medium">Tier</th>
                        <th className="px-3 py-2 font-medium">Energy</th>
                        <th className="px-3 py-2 font-medium">Entropy</th>
                        <th className="px-3 py-2 font-medium">Size</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-700/60">
                      {energyReport.entries.slice(0, 12).map((entry: SeedEnergyEntry, idx: number) => {
                        const tier = entry.tier ?? "COLD";
                        const tierColor =
                          tier === "HOT"
                            ? "#10b981"
                            : tier === "WARM"
                            ? "#22d3ee"
                            : tier === "PRUNE"
                            ? "#ff1e38"
                            : "#94a3b8";
                        return (
                          <tr key={`${entry.filename}-${idx}`} className="hover:bg-slate-700/30">
                            <td className="px-3 py-2 font-mono text-slate-200">
                              {entry.filename}
                            </td>
                            <td className="px-3 py-2">
                              <span
                                className="rounded px-2 py-0.5 text-[10px] font-medium"
                                style={{
                                  backgroundColor: `${tierColor}22`,
                                  color: tierColor,
                                }}
                              >
                                {tier}
                              </span>
                            </td>
                            <td className="px-3 py-2 text-slate-300">
                              {entry.energy_score.toFixed(1)}
                            </td>
                            <td className="px-3 py-2 text-slate-300">
                              {entry.entropy_bits.toFixed(2)}
                            </td>
                            <td className="px-3 py-2 text-slate-300">
                              {formatBytes(entry.size_bytes)}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        </div>
      </div>

      <div className="pointer-events-fixed fixed bottom-4 right-4 z-50 flex w-72 flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`rounded-md px-4 py-2 text-sm shadow-lg ${
              t.kind === "success"
                ? "bg-[#10b981] text-white"
                : t.kind === "error"
                ? "bg-[#dc2626] text-white"
                : "bg-[#ff1e38] text-white"
            }`}
          >
            {t.message}
          </div>
        ))}
      </div>
    </div>
  );
};

export default CorpusWorkbench;
