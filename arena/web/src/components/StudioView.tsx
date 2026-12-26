import { useEffect, useMemo, useState } from "react";
import type { ReactElement } from "react";
import {
  Cpu,
  FolderOpen,
  Play,
  RefreshCw,
  Search,
  Send,
  Sparkles,
  Square,
  X,
} from "lucide-react";
import { ContextStrip, EmptyState, GlassCard, KpiTile, StatusBadge } from "./primitives";
import { getStudioAuthHeaders } from "../lib/studioApi";
import type { StudioJobSpec, StudioRunFolder, StudioStateSnapshot } from "../types/studio";

export interface StudioViewProps {
  studioState: StudioStateSnapshot;
  runs: StudioRunFolder[];
  busy: boolean;
  onLaunchJob: (spec: Partial<StudioJobSpec> & { kind: StudioJobSpec["kind"] }) => Promise<void>;
  onCancelJob: (jobId: string) => Promise<void>;
  onLoadRun: (path: string) => Promise<void>;
  onRefreshRuns: () => Promise<void>;
  onSendToArena: (targetId: string) => Promise<void>;
  onSelectTarget: (targetId: string) => void;
}

interface ProviderInfo {
  id: string;
  name: string;
}

interface BrowseEntry {
  name: string;
  path: string;
  is_dir: boolean;
}

interface BrowseResponse {
  path: string;
  entries: BrowseEntry[];
}

interface ProviderListResponse {
  providers: ProviderInfo[];
}

interface ModelListResponse {
  models: string[];
}

const LANGUAGES = ["c", "cpp", "python", "rust", "go", "js", "ts", "kotlin", "swift"] as const;

const STAGES = ["Scan", "Rank", "CKG", "Context", "Synth", "Validate", "Repair", "Done"] as const;

const STAGE_INDEX: Readonly<Record<string, number>> = {
  starting: 0,
  scan: 0,
  rank: 1,
  ckg: 2,
  context: 3,
  synth: 4,
  validate: 5,
  repair: 6,
  done: 7,
  loaded: 7,
};

async function apiGet<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: getStudioAuthHeaders() });
  if (!res.ok) {
    throw new Error(`GET ${path} failed with status ${res.status}`);
  }
  return (await res.json()) as T;
}

interface NumberFieldProps {
  label: string;
  value: number;
  onChange: (value: number) => void;
  step?: number;
}

function NumberField({ label, value, onChange, step = 1 }: NumberFieldProps): ReactElement {
  return (
    <label className="flex flex-col gap-1 text-xs uppercase tracking-wide text-zinc-400">
      {label}
      <input
        type="number"
        min={0}
        step={step}
        value={value}
        onChange={(e) => {
          const parsed = Number(e.target.value);
          onChange(Number.isFinite(parsed) ? parsed : 0);
        }}
        className="rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-white/30"
      />
    </label>
  );
}

export function StudioView({
  studioState,
  runs,
  busy,
  onLaunchJob,
  onCancelJob,
  onLoadRun,
  onRefreshRuns,
  onSendToArena,
  onSelectTarget,
}: StudioViewProps): ReactElement {
  const [sourcePath, setSourcePath] = useState<string>("");
  const [languages, setLanguages] = useState<Set<string>>(new Set(["c", "cpp"]));
  const [providers, setProviders] = useState<ProviderInfo[]>([]);
  const [providerId, setProviderId] = useState<string>("");
  const [models, setModels] = useState<string[]>([]);
  const [modelQuery, setModelQuery] = useState<string>("");
  const [model, setModel] = useState<string>("");
  const [maxTargets, setMaxTargets] = useState<number>(10);
  const [maxRepair, setMaxRepair] = useState<number>(2);
  const [budget, setBudget] = useState<number>(5);
  const [autoEnqueue, setAutoEnqueue] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [browseOpen, setBrowseOpen] = useState<boolean>(false);
  const [browsePath, setBrowsePath] = useState<string>("/");
  const [browseEntries, setBrowseEntries] = useState<BrowseEntry[]>([]);

  const [loadOpen, setLoadOpen] = useState<boolean>(false);
  const [loadPath, setLoadPath] = useState<string>("");
  const [runFilter, setRunFilter] = useState<string>("");

  useEffect(() => {
    let cancelled = false;
    apiGet<ProviderListResponse>("/api/v1/providers")
      .then((data) => {
        if (!cancelled) setProviders(data.providers);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load providers");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!providerId) {
      setModels([]);
      return;
    }
    let cancelled = false;
    apiGet<ModelListResponse>(`/api/v1/providers/${encodeURIComponent(providerId)}/models`)
      .then((data) => {
        if (!cancelled) setModels(data.models);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load models");
      });
    return () => {
      cancelled = true;
    };
  }, [providerId]);

  useEffect(() => {
    if (!browseOpen) return;
    let cancelled = false;
    apiGet<BrowseResponse>(`/api/v1/fs/browse?path=${encodeURIComponent(browsePath)}`)
      .then((data) => {
        if (!cancelled) setBrowseEntries(data.entries);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Browse failed");
      });
    return () => {
      cancelled = true;
    };
  }, [browseOpen, browsePath]);

  const filteredModels = useMemo<string[]>(() => {
    const q = modelQuery.trim().toLowerCase();
    return q ? models.filter((m) => m.toLowerCase().includes(q)) : models;
  }, [models, modelQuery]);

  const filteredRuns = useMemo<StudioRunFolder[]>(() => {
    const q = runFilter.trim().toLowerCase();
    return q
      ? runs.filter((r) => r.name.toLowerCase().includes(q) || r.path.toLowerCase().includes(q))
      : runs;
  }, [runs, runFilter]);

  const normalizedStage = (studioState.stage || "").toLowerCase();
  const stageIndex = STAGE_INDEX[normalizedStage] ?? -1;
  const recentEvents = studioState.events.slice(-20);
  const targets = studioState.targets;
  const readyTargets = targets.filter((t) => t.stage === "ready");

  const toggleLanguage = (lang: string): void => {
    setLanguages((prev) => {
      const next = new Set(prev);
      if (next.has(lang)) next.delete(lang);
      else next.add(lang);
      return next;
    });
  };

  const buildSpec = (kind: StudioJobSpec["kind"]): Partial<StudioJobSpec> & { kind: StudioJobSpec["kind"] } => ({
    kind,
    source_dir: sourcePath,
    languages: Array.from(languages),
    provider_id: providerId || undefined,
    model: model || undefined,
    max_targets: maxTargets,
    max_repair_attempts: maxRepair,
    budget_usd: budget,
    auto_enqueue: autoEnqueue,
  });

  const handleLaunch = (kind: StudioJobSpec["kind"]): void => {
    setError(null);
    onLaunchJob(buildSpec(kind)).catch((err: unknown) => {
      setError(err instanceof Error ? err.message : "Launch failed");
    });
  };

  const handleLoadRun = (path: string): void => {
    setError(null);
    onLoadRun(path)
      .then(() => {
        setLoadOpen(false);
        setSourcePath(path);
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Load failed");
      });
  };

  return (
    <div className="flex flex-col gap-4 p-4 text-zinc-100">
      <ContextStrip
        items={[
          { label: "Mode", value: "Create" },
          { label: "Job Status", value: studioState.job_status ?? "idle" },
          { label: "Active Stage", value: studioState.stage || "none" },
          { label: "Loaded Run", value: studioState.loaded_run_dir ?? "none" },
        ]}
      />

      {error !== null && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-2 text-sm text-red-200">
          {error}
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <KpiTile label="Targets Ready" value={String(readyTargets.length)} />
        <KpiTile
          label="Prompt / Completion Tokens"
          value={`${studioState.usage?.prompt_tokens ?? 0} / ${studioState.usage?.completion_tokens ?? 0}`}
        />
        <KpiTile
          label="Estimated Cost ($)"
          value={(studioState.usage?.estimated_cost_usd ?? 0).toFixed(2)}
        />
        <KpiTile label="Candidates Ranked" value={String(studioState.candidates?.length ?? 0)} />
      </div>

      <GlassCard className="flex flex-col gap-4 p-5">
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex flex-1 flex-col gap-1 text-xs uppercase tracking-wide text-zinc-400">
            Source folder
            <input
              value={sourcePath}
              onChange={(e) => setSourcePath(e.target.value)}
              placeholder="/path/to/project"
              className="rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-white/30"
            />
          </label>
          <button
            type="button"
            onClick={() => setBrowseOpen(true)}
            className="inline-flex items-center gap-2 rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm hover:bg-white/10"
          >
            <FolderOpen className="h-4 w-4" /> Browse
          </button>
          <button
            type="button"
            onClick={() => setLoadOpen(true)}
            className="inline-flex items-center gap-2 rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm hover:bg-white/10"
          >
            <Sparkles className="h-4 w-4" /> Load Past Run
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          {LANGUAGES.map((lang) => {
            const active = languages.has(lang);
            return (
              <button
                key={lang}
                type="button"
                onClick={() => toggleLanguage(lang)}
                aria-pressed={active}
                className={`rounded-full border px-3 py-1 text-xs ${
                  active
                    ? "border-sky-400/60 bg-sky-400/20 text-sky-100"
                    : "border-white/10 bg-white/5 text-zinc-400"
                }`}
              >
                {lang}
              </button>
            );
          })}
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <label className="flex flex-col gap-1 text-xs uppercase tracking-wide text-zinc-400">
            BYOK Provider
            <select
              value={providerId}
              onChange={(e) => {
                setProviderId(e.target.value);
                setModel("");
              }}
              className="rounded-lg border border-white/10 bg-zinc-900 px-3 py-2 text-sm text-zinc-100"
            >
              <option value="">Select provider</option>
              {providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>

          <div className="flex flex-col gap-1 text-xs uppercase tracking-wide text-zinc-400">
            Model
            <div className="flex items-center gap-2 rounded-lg border border-white/10 bg-white/5 px-3 py-2">
              <Search className="h-4 w-4 text-zinc-500" />
              <input
                value={modelQuery}
                onChange={(e) => setModelQuery(e.target.value)}
                placeholder={model || "Filter models"}
                className="w-full bg-transparent text-sm normal-case text-zinc-100 outline-none"
                aria-label="Filter models"
              />
            </div>
            <select
              value={model}
              onChange={(e) => setModel(e.target.value)}
              disabled={!providerId}
              className="rounded-lg border border-white/10 bg-zinc-900 px-3 py-2 text-sm normal-case text-zinc-100 disabled:opacity-50"
            >
              <option value="">Select model</option>
              {filteredModels.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-3">
          <NumberField label="Max Targets" value={maxTargets} onChange={setMaxTargets} />
          <NumberField label="Max Repair Attempts" value={maxRepair} onChange={setMaxRepair} />
          <NumberField label="Budget (USD)" value={budget} onChange={setBudget} step={0.5} />
        </div>

        <label className="flex items-center gap-2 text-sm text-zinc-300">
          <input
            type="checkbox"
            checked={autoEnqueue}
            onChange={(e) => setAutoEnqueue(e.target.checked)}
            className="h-4 w-4 accent-red-500"
          />
          Auto-enqueue validated harnesses to Arena
        </label>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy || sourcePath.trim() === ""}
            onClick={() => handleLaunch("rank")}
            className="inline-flex items-center gap-2 rounded-lg border border-white/10 bg-white/5 px-4 py-2 text-sm hover:bg-white/10 disabled:opacity-50"
          >
            <Play className="h-4 w-4" /> Start job
          </button>
          {Boolean(studioState.active_job_id) && (
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setError(null);
                onCancelJob(studioState.active_job_id as string).catch((err: unknown) => {
                  setError(err instanceof Error ? err.message : "Cancel failed");
                });
              }}
              className="inline-flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2 text-sm text-red-200 hover:bg-red-500/20 disabled:opacity-50"
            >
              <Square className="h-4 w-4" /> Cancel job
            </button>
          )}
        </div>
      </GlassCard>

      <GlassCard className="flex flex-col gap-3 p-5">
        <div className="text-xs uppercase tracking-wide text-zinc-400">Pipeline</div>
        <ol className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-8">
          {STAGES.map((name, idx) => {
            const reached = stageIndex >= 0 && idx <= stageIndex;
            const current = idx === stageIndex;
            return (
              <li
                key={name}
                className={`rounded-lg border px-3 py-2 text-center text-xs ${
                  current
                    ? "border-sky-400/60 bg-sky-400/20 text-sky-100"
                    : reached
                      ? "border-white/20 bg-white/10 text-zinc-200"
                      : "border-white/10 bg-white/5 text-zinc-500"
                }`}
              >
                {name}
              </li>
            );
          })}
        </ol>
        <div className="flex items-center gap-2 text-xs text-zinc-400">
          <Cpu className="h-4 w-4" />
          <StatusBadge tone="info">{studioState.job_status ?? "idle"}</StatusBadge>
        </div>
      </GlassCard>

      <GlassCard className="flex flex-col gap-3 p-5">
        <div className="flex items-center justify-between">
          <div className="text-xs uppercase tracking-wide text-zinc-400">Targets</div>
          <div className="text-xs text-zinc-500">{targets.length} total</div>
        </div>
        {targets.length === 0 ? (
          <EmptyState title="No targets yet" description="Run a job to discover harness targets." />
        ) : (
          <ul className="flex flex-col gap-2">
            {targets.map((t) => (
              <li
                key={t.target_id}
                className="flex items-center justify-between rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm"
              >
                <button
                  type="button"
                  onClick={() => onSelectTarget(t.target_id)}
                  className="text-left text-zinc-100 hover:underline"
                >
                  {t.symbol || t.target_id}
                </button>
                <div className="flex items-center gap-2">
                  <StatusBadge tone="neutral">{t.stage}</StatusBadge>
                  {t.stage === "ready" && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => {
                        setError(null);
                        onSendToArena(t.target_id).catch((err: unknown) => {
                          setError(err instanceof Error ? err.message : "Send failed");
                        });
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-xs hover:bg-white/10 disabled:opacity-50"
                    >
                      <Send className="h-3 w-3" /> Send to Arena
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </GlassCard>

      <GlassCard className="flex flex-col gap-3 p-5">
        <div className="flex items-center justify-between">
          <div className="text-xs uppercase tracking-wide text-zinc-400">Recent events</div>
          <button
            type="button"
            onClick={() => {
              setError(null);
              onRefreshRuns().catch((err: unknown) => {
                setError(err instanceof Error ? err.message : "Refresh failed");
              });
            }}
            className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-xs hover:bg-white/10"
          >
            <RefreshCw className="h-3 w-3" /> Refresh runs
          </button>
        </div>
        {recentEvents.length === 0 ? (
          <EmptyState title="No events" description="Events will appear here as the job progresses." />
        ) : (
          <ul className="flex flex-col gap-1 font-mono text-xs text-zinc-300">
            {recentEvents.map((ev, idx) => (
              <li key={idx}>{typeof ev === "string" ? ev : JSON.stringify(ev)}</li>
            ))}
          </ul>
        )}
      </GlassCard>

      {browseOpen && (
        <GlassCard className="flex flex-col gap-3 p-5">
          <div className="flex items-center justify-between">
            <div className="text-xs uppercase tracking-wide text-zinc-400">Browse: {browsePath}</div>
            <button
              type="button"
              onClick={() => setBrowseOpen(false)}
              aria-label="Close browser"
              className="rounded-lg p-1 hover:bg-white/10"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                const parent = browsePath.replace(/\/[^/]+\/?$/, "") || "/";
                setBrowsePath(parent);
              }}
              className="rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-xs hover:bg-white/10"
            >
              Up
            </button>
          </div>
          <ul className="flex max-h-64 flex-col gap-1 overflow-auto text-sm">
            {browseEntries
              .filter((entry) => entry.is_dir)
              .map((entry) => (
                <li key={entry.path}>
                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => setBrowsePath(entry.path)}
                      className="text-left text-zinc-200 hover:underline"
                    >
                      {entry.name}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setSourcePath(entry.path);
                        setBrowseOpen(false);
                      }}
                      className="rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-xs hover:bg-white/10"
                    >
                      Select
                    </button>
                  </div>
                </li>
              ))}
          </ul>
        </GlassCard>
      )}

      {loadOpen && (
        <GlassCard className="flex flex-col gap-3 p-5">
          <div className="flex items-center justify-between">
            <div className="text-xs uppercase tracking-wide text-zinc-400">Load past run</div>
            <button
              type="button"
              onClick={() => setLoadOpen(false)}
              aria-label="Close run loader"
              className="rounded-lg p-1 hover:bg-white/10"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <input
            value={runFilter}
            onChange={(e) => setRunFilter(e.target.value)}
            placeholder="Filter runs"
            className="rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-white/30"
          />
          <div className="flex gap-2">
            <input
              value={loadPath}
              onChange={(e) => setLoadPath(e.target.value)}
              placeholder="Or enter run folder path"
              className="flex-1 rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-white/30"
            />
            <button
              type="button"
              disabled={busy || loadPath.trim() === ""}
              onClick={() => handleLoadRun(loadPath.trim())}
              className="rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm hover:bg-white/10 disabled:opacity-50"
            >
              Load
            </button>
          </div>
          {filteredRuns.length === 0 ? (
            <EmptyState title="No runs found" description="Run a job or adjust the filter." />
          ) : (
            <ul className="flex max-h-64 flex-col gap-1 overflow-auto text-sm">
              {filteredRuns.map((run) => (
                <li key={run.path}>
                  <button
                    type="button"
                    onClick={() => handleLoadRun(run.path)}
                    className="w-full rounded-lg px-2 py-1 text-left hover:bg-white/10"
                  >
                    <span className="text-zinc-100">{run.name}</span>
                    <span className="ml-2 text-xs text-zinc-500">{run.path}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </GlassCard>
      )}
    </div>
  );
}