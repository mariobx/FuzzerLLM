import { useEffect, useMemo, useState } from "react";
import {
  Check,
  Code2,
  Copy,
  GitCompare,
  Network,
  RefreshCw,
  Send,
  Sparkles,
  Wrench,
} from "lucide-react";
import { ContextStrip, EmptyState, GlassCard, StatusBadge } from "./primitives";
import { getStudioAuthHeaders } from "../lib/studioApi";
import type { StudioTargetArtifact } from "../types/studio";

export interface WorkbenchViewProps {
  targets: StudioTargetArtifact[];
  selectedTargetId: string | null;
  initialGuidance?: string;
  busy?: boolean;
  onSelectTarget: (targetId: string) => void;
  onRunRepair: (payload: {
    target_id: string;
    harness_code: string;
    compiler_error: string;
    guidance: string;
    provider_id?: string;
    model?: string;
    language: string;
  }) => Promise<void>;
  onSendToArena: (target: StudioTargetArtifact, switchToArena: boolean) => Promise<void>;
}

type WorkbenchTab =
  | "harness"
  | "split"
  | "source"
  | "checks"
  | "callers"
  | "seeds";

interface ProviderInfo {
  id: string;
  label?: string;
  name?: string;
}

interface RepairAttemptDiffLike {
  attempt?: number;
  compiler_error?: string;
  unified_diff?: string;
  harness_code?: string;
  passed?: boolean;
  model?: string;
  ts_ms?: number;
}

interface AttemptLike {
  id?: string;
  label?: string;
  unified_diff?: string;
  diff?: string;
  summary?: string;
  status?: string;
  model?: string;
  passed?: boolean;
  compiler_error?: string;
  harness_code?: string;
}

const TABS: Array<{ id: WorkbenchTab; label: string; icon: typeof Code2 }> = [
  { id: "harness", label: "Harness", icon: Code2 },
  { id: "split", label: "Split: Source / Harness", icon: GitCompare },
  { id: "source", label: "Target Source", icon: Code2 },
  { id: "checks", label: "Checks & Repairs", icon: Wrench },
  { id: "callers", label: "Callers", icon: Network },
  { id: "seeds", label: "Seeds & Dict", icon: Sparkles },
];

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function extractProviders(payload: unknown): ProviderInfo[] {
  const rawList: unknown[] = Array.isArray(payload)
    ? payload
    : payload && typeof payload === "object" && Array.isArray((payload as { providers?: unknown[] }).providers)
      ? ((payload as { providers?: unknown[] }).providers ?? [])
      : [];
  const out: ProviderInfo[] = [];
  for (const item of rawList) {
    if (typeof item === "string") {
      out.push({ id: item });
      continue;
    }
    if (item && typeof item === "object") {
      const record = item as Record<string, unknown>;
      const id = asString(record.id) || asString(record.provider_id) || asString(record.name);
      if (!id) continue;
      out.push({
        id,
        label: asString(record.label) || asString(record.display_name) || asString(record.name) || undefined,
      });
    }
  }
  return out;
}

function extractModels(payload: unknown): string[] {
  const rawList: unknown[] = Array.isArray(payload)
    ? payload
    : payload && typeof payload === "object" && Array.isArray((payload as { models?: unknown[] }).models)
      ? ((payload as { models?: unknown[] }).models ?? [])
      : [];
  const out: string[] = [];
  for (const item of rawList) {
    if (typeof item === "string") {
      out.push(item);
      continue;
    }
    if (item && typeof item === "object") {
      const record = item as Record<string, unknown>;
      const id = asString(record.id) || asString(record.model) || asString(record.name);
      if (id) out.push(id);
    }
  }
  return out;
}

function extractAttempts(diagnostics: unknown): AttemptLike[] {
  if (!diagnostics || typeof diagnostics !== "object") return [];
  const record = diagnostics as Record<string, unknown>;
  const raw = record.repair_attempts ?? record.attempts ?? record.repairs;
  if (!Array.isArray(raw)) return [];
  const out: AttemptLike[] = [];
  for (const item of raw) {
    if (item && typeof item === "object") {
      const entry = item as Record<string, unknown>;
      out.push({
        id: asString(entry.id) || undefined,
        label: asString(entry.label) || asString(entry.summary) || undefined,
        unified_diff: asString(entry.unified_diff) || asString(entry.diff) || undefined,
        diff: asString(entry.diff) || undefined,
        summary: asString(entry.summary) || undefined,
        status: asString(entry.status) || undefined,
        model: asString(entry.model) || undefined,
        passed: typeof entry.passed === "boolean" ? entry.passed : undefined,
        compiler_error: asString(entry.compiler_error) || undefined,
        harness_code: asString(entry.harness_code) || undefined,
      });
    }
  }
  return out;
}

function mapRepairDiffs(repairs: RepairAttemptDiffLike[]): AttemptLike[] {
  const out: AttemptLike[] = [];
  for (let index = 0; index < repairs.length; index += 1) {
    const item = repairs[index];
    if (!item || typeof item !== "object") continue;
    const attemptNumber = asNumber(item.attempt);
    const pos = typeof attemptNumber === "number" ? attemptNumber : index + 1;
    const passed = typeof item.passed === "boolean" ? item.passed : undefined;
    const status = passed === true ? "passed" : passed === false ? "failed" : undefined;
    out.push({
      id: `attempt-${pos}`,
      label: `Attempt ${pos}${status ? ` (${status})` : ""}`,
      unified_diff: asString(item.unified_diff) || undefined,
      diff: asString(item.unified_diff) || undefined,
      summary: asString(item.compiler_error) || undefined,
      status,
      model: asString(item.model) || undefined,
      passed,
      compiler_error: asString(item.compiler_error) || undefined,
      harness_code: asString(item.harness_code) || undefined,
    });
  }
  return out;
}

function extractDiagnosticMessages(diagnostics: unknown): string[] {
  if (diagnostics == null) return [];
  if (typeof diagnostics === "string") {
    return diagnostics
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
  }
  if (Array.isArray(diagnostics)) {
    const out: string[] = [];
    for (const item of diagnostics) {
      if (typeof item === "string") {
        const trimmed = item.trim();
        if (trimmed) out.push(trimmed);
      } else if (typeof item === "number" || typeof item === "boolean") {
        out.push(String(item));
      } else if (item && typeof item === "object") {
        const entry = item as Record<string, unknown>;
        const message = asString(entry.message) || asString(entry.text) || asString(entry.error);
        const code = asString(entry.code);
        if (message) out.push(code ? `[${code}] ${message}` : message);
      }
    }
    return out;
  }
  if (typeof diagnostics === "object") {
    const record = diagnostics as Record<string, unknown>;
    const raw = record.messages ?? record.items ?? record.errors ?? record.diagnostics;
    if (raw !== undefined) {
      return extractDiagnosticMessages(raw);
    }
  }
  return [];
}

function diffLineClass(line: string): string {
  if (line.startsWith("@@")) return "text-cyan-300 bg-cyan-500/10";
  if (line.startsWith("+")) return "text-emerald-300 bg-emerald-400/10";
  if (line.startsWith("-")) return "text-rose-300 bg-rose-400/10";
  return "text-white/70";
}

function DiffViewer({ diff }: { diff: string }) {
  const lines = diff.split("\n");
  return (
    <div className="font-mono text-xs leading-5 rounded-lg border border-white/10 bg-black/40 p-3 overflow-auto max-h-64">
      {lines.map((line, index) => (
        <div key={index} className={`px-1 whitespace-pre-wrap ${diffLineClass(line)}`}>
          {line.length > 0 ? line : " "}
        </div>
      ))}
    </div>
  );
}

function CodeBlock({
  code,
  wrap,
  readOnly,
  onChange,
}: {
  code: string;
  wrap: boolean;
  readOnly: boolean;
  onChange?: (value: string) => void;
}) {
  if (readOnly) {
    return (
      <pre
        className={`font-mono text-xs leading-5 rounded-lg border border-white/10 bg-black/40 p-3 overflow-auto max-h-96 text-white/80 ${
          wrap ? "whitespace-pre-wrap break-words" : "whitespace-pre"
        }`}
      >
        {code || "// no code available"}
      </pre>
    );
  }
  return (
    <textarea
      value={code}
      onChange={(event) => onChange?.(event.target.value)}
      spellCheck={false}
      className={`w-full font-mono text-xs leading-5 rounded-lg border border-white/10 bg-black/40 p-3 text-white/85 focus:outline-none focus:ring-1 focus:ring-rose-400/50 ${
        wrap ? "whitespace-pre-wrap break-words" : "whitespace-pre"
      }`}
      rows={18}
    />
  );
}

export default function WorkbenchView({
  targets,
  selectedTargetId,
  initialGuidance,
  busy,
  onSelectTarget,
  onRunRepair,
  onSendToArena,
}: WorkbenchViewProps) {
  const active = useMemo<StudioTargetArtifact | null>(() => {
    if (targets.length === 0) return null;
    if (selectedTargetId) {
      const match = targets.find((item) => item.target_id === selectedTargetId);
      if (match) return match;
    }
    return targets[0] ?? null;
  }, [targets, selectedTargetId]);

  const [tab, setTab] = useState<WorkbenchTab>("harness");
  const [wrap, setWrap] = useState(true);
  const [harnessDraft, setHarnessDraft] = useState("");
  const [copied, setCopied] = useState(false);
  const [guidance, setGuidance] = useState(initialGuidance ?? "");
  const [compilerError, setCompilerError] = useState("");
  const [providers, setProviders] = useState<ProviderInfo[]>([]);
  const [providerId, setProviderId] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [modelQuery, setModelQuery] = useState("");
  const [model, setModel] = useState("");
  const [attemptIndex, setAttemptIndex] = useState(0);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    setHarnessDraft(active?.harness_code ?? "");
  }, [active?.target_id, active?.harness_code]);

  useEffect(() => {
    if (typeof initialGuidance === "string") {
      setGuidance(initialGuidance);
    }
  }, [initialGuidance]);

  const diagnosticMessages = useMemo(
    () => extractDiagnosticMessages(active?.diagnostics),
    [active?.diagnostics],
  );

  useEffect(() => {
    setCompilerError(diagnosticMessages[0] ?? "");
  }, [active?.target_id, diagnosticMessages]);

  const attempts = useMemo<AttemptLike[]>(() => {
    const repairs = (active?.repairs ?? []) as RepairAttemptDiffLike[];
    const mapped = Array.isArray(repairs) && repairs.length > 0 ? mapRepairDiffs(repairs) : [];
    if (mapped.length > 0) return mapped;
    return extractAttempts(active?.diagnostics);
  }, [active?.repairs, active?.diagnostics]);

  useEffect(() => {
    setAttemptIndex(0);
  }, [active?.target_id]);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const response = await fetch("/api/v1/providers", {
          headers: getStudioAuthHeaders(),
        });
        if (!response.ok) return;
        const json: unknown = await response.json();
        if (cancelled) return;
        const next = extractProviders(json);
        setProviders(next);
        if (next.length > 0 && !providerId) {
          setProviderId(next[0].id);
        }
      } catch {
        // ignore provider fetch failure
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [providerId]);

  useEffect(() => {
    if (!providerId) {
      setModels([]);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const response = await fetch(
          `/api/v1/providers/${encodeURIComponent(providerId)}/models`,
          { headers: getStudioAuthHeaders() },
        );
        if (!response.ok) return;
        const json: unknown = await response.json();
        if (cancelled) return;
        const next = extractModels(json);
        setModels(next);
        setModel((current) => (current && next.includes(current) ? current : next[0] ?? current));
      } catch {
        // ignore model fetch failure
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [providerId]);

  const filteredModels = useMemo(() => {
    const query = modelQuery.trim().toLowerCase();
    if (!query) return models;
    return models.filter((item) => item.toLowerCase().includes(query));
  }, [models, modelQuery]);

  const activeAttempt = attempts[attemptIndex] ?? attempts[0] ?? null;
  const activeDiff = activeAttempt?.unified_diff ?? activeAttempt?.diff ?? "";

  const handleCopyHarness = async () => {
    const text = harnessDraft || active?.harness_code || "";
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  const handleRunRepair = async () => {
    if (!active) return;
    setRunning(true);
    try {
      await onRunRepair({
        target_id: active.target_id,
        harness_code: harnessDraft || active.harness_code || "",
        compiler_error: compilerError,
        guidance,
        provider_id: providerId || undefined,
        model: model || undefined,
        language: active.language,
      });
    } finally {
      setRunning(false);
    }
  };

  if (!active) {
    return (
      <EmptyState
        title="No target artifact selected"
        description="Select a target artifact to open the unified studio workbench."
      />
    );
  }

  const isBusy = Boolean(busy) || running;

  return (
    <div className="flex flex-col gap-4">
      <ContextStrip
        items={[
          { label: "Target", value: active.target_id },
          { label: "Language", value: active.language || "unknown" },
          { label: "Stage", value: active.stage || "draft" },
          { label: "Repairs", value: String(attempts.length) },
          { label: "Compliance", value: active.compliance_ok ? "pass" : "pending" },
        ]}
      />

      <GlassCard className="p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            {targets.map((target) => {
              const selected = target.target_id === active.target_id;
              return (
                <button
                  key={target.target_id}
                  type="button"
                  onClick={() => onSelectTarget(target.target_id)}
                  className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
                    selected
                      ? "border-rose-400/60 bg-rose-500/20 text-rose-100"
                      : "border-white/15 bg-white/5 text-white/70 hover:border-white/25 hover:text-white"
                  }`}
                >
                  {target.target_id}
                </button>
              );
            })}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopyHarness}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 py-1.5 text-xs font-medium text-white/80 transition hover:border-white/25 hover:text-white"
            >
              {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? "Copied" : "Copy harness"}
            </button>
            <button
              type="button"
              onClick={() => void onSendToArena(active, true)}
              disabled={isBusy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-100 transition hover:bg-cyan-500/25 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
              Send to Arena
            </button>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          {TABS.map(({ id, label, icon: Icon }) => {
            const selected = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  selected
                    ? "bg-white/15 text-white"
                    : "text-white/60 hover:bg-white/5 hover:text-white/85"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </button>
            );
          })}
          <div className="ml-auto flex items-center gap-2">
            <button
              type="button"
              onClick={() => setWrap((current) => !current)}
              className="rounded-lg border border-white/15 bg-white/5 px-2.5 py-1 text-xs text-white/70 transition hover:border-white/25 hover:text-white"
            >
              {wrap ? "Wrap: on" : "Wrap: off"}
            </button>
          </div>
        </div>
      </GlassCard>

      <GlassCard className="p-4">
        {tab === "harness" && (
          <div className="flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Harness code</h3>
              <StatusBadge tone={active.compliance_ok ? "ok" : "warn"}>{active.compliance_ok ? "compliant" : "pending"}</StatusBadge>
            </div>
            <CodeBlock code={harnessDraft} wrap={wrap} readOnly={false} onChange={setHarnessDraft} />
          </div>
        )}

        {tab === "split" && (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="flex flex-col gap-2">
              <h3 className="text-sm font-semibold text-white">Target Source</h3>
              <CodeBlock code={active.source_code ?? ""} wrap={wrap} readOnly />
            </div>
            <div className="flex flex-col gap-2">
              <h3 className="text-sm font-semibold text-white">Harness</h3>
              <CodeBlock code={harnessDraft} wrap={wrap} readOnly={false} onChange={setHarnessDraft} />
            </div>
          </div>
        )}

        {tab === "source" && (
          <div className="flex flex-col gap-2">
            <h3 className="text-sm font-semibold text-white">Target Source</h3>
            <CodeBlock code={active.source_code ?? ""} wrap={wrap} readOnly />
          </div>
        )}

        {tab === "checks" && (
          <div className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <h3 className="text-sm font-semibold text-white">Diagnostics</h3>
              {diagnosticMessages.length === 0 ? (
                <p className="text-xs text-white/50">No diagnostics reported.</p>
              ) : (
                <ul className="flex flex-col gap-1.5">
                  {diagnosticMessages.map((message, index) => (
                    <li
                      key={`${index}-${message.slice(0, 32)}`}
                      className="rounded-lg border border-white/10 bg-black/30 px-3 py-2 font-mono text-xs text-rose-200"
                    >
                      {message}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="flex flex-col gap-2">
              <h3 className="text-sm font-semibold text-white">Repair attempts</h3>
              {attempts.length === 0 ? (
                <p className="text-xs text-white/50">No repair attempts recorded.</p>
              ) : (
                <div className="flex flex-wrap items-center gap-1.5">
                  {attempts.map((attempt, index) => {
                    const selected = index === attemptIndex;
                    return (
                      <button
                        key={attempt.id ?? `attempt-${index}`}
                        type="button"
                        onClick={() => setAttemptIndex(index)}
                        className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
                          selected
                            ? "border-rose-400/60 bg-rose-500/20 text-rose-100"
                            : "border-white/15 bg-white/5 text-white/70 hover:border-white/25 hover:text-white"
                        }`}
                      >
                        {attempt.label ?? `Attempt ${index + 1}`}
                      </button>
                    );
                  })}
                </div>
              )}
              {activeAttempt && (
                <div className="flex flex-col gap-2">
                  {activeAttempt.model && (
                    <p className="text-xs text-white/50">Model: {activeAttempt.model}</p>
                  )}
                  {activeAttempt.passed !== undefined && (
                    <StatusBadge tone={activeAttempt.passed ? "ok" : "err"}>{activeAttempt.passed ? "passed" : "failed"}</StatusBadge>
                  )}
                  {activeDiff ? (
                    <DiffViewer diff={activeDiff} />
                  ) : (
                    <p className="text-xs text-white/50">No diff available for this attempt.</p>
                  )}
                </div>
              )}
            </div>

            <div className="flex flex-col gap-3 border-t border-white/10 pt-4">
              <h3 className="text-sm font-semibold text-white">Run a new repair</h3>
              <div className="grid gap-3 md:grid-cols-2">
                <label className="flex flex-col gap-1 text-xs text-white/60">
                  Provider
                  <select
                    value={providerId}
                    onChange={(event) => setProviderId(event.target.value)}
                    className="rounded-lg border border-white/15 bg-black/40 px-2.5 py-1.5 text-xs text-white/85 focus:outline-none focus:ring-1 focus:ring-rose-400/50"
                  >
                    <option value="">(none)</option>
                    {providers.map((provider) => (
                      <option key={provider.id} value={provider.id}>
                        {provider.label ?? provider.name ?? provider.id}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-xs text-white/60">
                  Model
                  <input
                    value={modelQuery}
                    onChange={(event) => setModelQuery(event.target.value)}
                    placeholder="Filter models"
                    className="rounded-lg border border-white/15 bg-black/40 px-2.5 py-1.5 text-xs text-white/85 focus:outline-none focus:ring-1 focus:ring-rose-400/50"
                  />
                  <select
                    value={model}
                    onChange={(event) => setModel(event.target.value)}
                    className="rounded-lg border border-white/15 bg-black/40 px-2.5 py-1.5 text-xs text-white/85 focus:outline-none focus:ring-1 focus:ring-rose-400/50"
                  >
                    <option value="">(auto)</option>
                    {filteredModels.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label className="flex flex-col gap-1 text-xs text-white/60">
                Compiler error
                <textarea
                  value={compilerError}
                  onChange={(event) => setCompilerError(event.target.value)}
                  rows={3}
                  spellCheck={false}
                  className="w-full font-mono rounded-lg border border-white/15 bg-black/40 px-2.5 py-1.5 text-xs text-white/85 focus:outline-none focus:ring-1 focus:ring-rose-400/50"
                />
              </label>
              <label className="flex flex-col gap-1 text-xs text-white/60">
                Guidance
                <textarea
                  value={guidance}
                  onChange={(event) => setGuidance(event.target.value)}
                  rows={3}
                  className="w-full rounded-lg border border-white/15 bg-black/40 px-2.5 py-1.5 text-xs text-white/85 focus:outline-none focus:ring-1 focus:ring-rose-400/50"
                />
              </label>
              <div>
                <button
                  type="button"
                  onClick={() => void handleRunRepair()}
                  disabled={isBusy}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/50 bg-rose-500/20 px-3 py-1.5 text-xs font-medium text-rose-100 transition hover:bg-rose-500/30 disabled:opacity-50"
                >
                  {isBusy ? (
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Wrench className="h-3.5 w-3.5" />
                  )}
                  Run repair
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === "callers" && (
          <div className="flex flex-col gap-2">
            <h3 className="text-sm font-semibold text-white">Callers</h3>
            {(active.callers ?? []).length === 0 ? (
              <p className="text-xs text-white/50">No callers recorded.</p>
            ) : (
              <ul className="flex flex-col gap-1.5">
                {(active.callers ?? []).map((caller, index) => (
                  <li
                    key={`${index}-${caller}`}
                    className="rounded-lg border border-white/10 bg-black/30 px-3 py-2 font-mono text-xs text-white/75"
                  >
                    {caller}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        {tab === "seeds" && (
          <div className="flex flex-col gap-2">
            <h3 className="text-sm font-semibold text-white">Seeds &amp; dictionary</h3>
            {(active.seeds_count > 0 || (active.dict_entries && active.dict_entries.length > 0)) ? (
              <CodeBlock code={JSON.stringify({ seeds_count: active.seeds_count, corpus_dir: active.corpus_dir, dict_entries: active.dict_entries }, null, 2)} wrap={wrap} readOnly />
            ) : (
              <p className="text-xs text-white/50">No seed data available.</p>
            )}
          </div>
        )}
      </GlassCard>
    </div>
  );
}