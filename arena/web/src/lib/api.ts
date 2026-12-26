import type {
  CampaignDiff,
  CampaignHeader,
  CampaignReplay,
  CampaignSnapshot,
  CrashRecord,
  CrashSummary,
  CorpusMinimizeResult,
  FleetStatus,
  FsBrowseResponse,
  HexRow,
  HistoryCampaign,
  MinimizeReport,
  ProviderStatusEntry,
  ProviderTestResult,
  QueueItem,
  QueueItemStatus,
  QueueSchedulePolicy,
  QueueSnapshot,
  QueueSource,
  ReplayReport,
  SeedEntry,
  SynthesisEngineId,
  SynthesisRecommendation,
  SynthesisRunRecord,
  TargetCoverageReport,
} from "../types/protocol";

const AUTH_TOKEN_KEY = "arena_auth_token";
const API_BASE = "/api/v1";

export class UnauthorizedError extends Error {
  constructor(message = "Unauthorized") {
    super(message);
    this.name = "UnauthorizedError";
    Object.setPrototypeOf(this, UnauthorizedError.prototype);
  }
}

export function getAuthToken(): string | null {
  try {
    return sessionStorage.getItem(AUTH_TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setAuthToken(token: string): void {
  try {
    sessionStorage.setItem(AUTH_TOKEN_KEY, token);
  } catch {
    /* ignore storage failures */
  }
}

export function clearAuthToken(): void {
  try {
    sessionStorage.removeItem(AUTH_TOKEN_KEY);
  } catch {
    /* ignore storage failures */
  }
}

interface FetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: BodyInit | null;
}

async function request<T>(path: string, options: FetchOptions = {}): Promise<T> {
  const { method = "GET", headers = {}, body = null } = options;

  const requestHeaders: Record<string, string> = {
    Accept: "application/json",
    ...headers,
  };

  const token = getAuthToken();
  if (token) {
    requestHeaders["Authorization"] = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    method,
    headers: requestHeaders,
    body,
  });

  const text = await response.text();

  if (!response.ok) {
    if (response.status === 401) {
      window.dispatchEvent(new CustomEvent("arena:unauthorized"));
      throw new UnauthorizedError();
    }
    throw new Error(text || `Request failed: ${response.status} ${response.statusText}`);
  }

  const parsed: T = text.length > 0 ? (JSON.parse(text) as T) : (undefined as unknown as T);

  return parsed;
}

export async function fetchHealth(): Promise<{ status: string; uptime_secs: number }> {
  return request("/health");
}

export async function fetchCampaign(): Promise<CampaignSnapshot> {
  const raw = await request<unknown>("/campaign");
  if (raw && typeof raw === "object" && "campaign" in raw && "targets" in raw) {
    return raw as CampaignSnapshot;
  }
  return { campaign: raw as CampaignHeader, targets: [], mode: "live", running: false, elapsed_secs: 0, duration_limit_secs: 0, worker_count: 0, max_workers: 0, mem_limit_mb: 0, aggregate: null } as CampaignSnapshot;
}

export async function startCampaign(durationSecs: number, workers: number): Promise<CampaignHeader> {
  return request("/campaign/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ duration_secs: durationSecs, workers }),
  });
}

export async function pauseCampaign(): Promise<CampaignHeader> {
  return request("/campaign/pause", { method: "POST" });
}

export async function resumeCampaign(): Promise<CampaignHeader> {
  return request("/campaign/resume", { method: "POST" });
}

export async function stopCampaign(): Promise<CampaignHeader> {
  return request("/campaign/stop", { method: "POST" });
}

export async function scaleWorkers(workers: number): Promise<CampaignHeader> {
  return request("/campaign/scale", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workers }),
  });
}

export async function controlWorker(
  workerId: string,
  action: "pause" | "resume" | "kill"
): Promise<{ worker_id: string; state: string }> {
  return request(`/workers/${encodeURIComponent(workerId)}/${action}`, { method: "POST" });
}

export async function fetchCoverage(targetId: string): Promise<TargetCoverageReport> {
  const raw = await request<{ report?: TargetCoverageReport } | TargetCoverageReport>(
    `/coverage/${encodeURIComponent(targetId)}`
  );
  if (raw && typeof raw === "object" && "report" in raw && raw.report) {
    return raw.report;
  }
  return raw as TargetCoverageReport;
}

export async function refreshCoverage(targetId: string): Promise<TargetCoverageReport> {
  const raw = await request<{ report?: TargetCoverageReport } | TargetCoverageReport>(
    `/coverage/${encodeURIComponent(targetId)}/refresh`,
    { method: "POST" }
  );
  if (raw && typeof raw === "object" && "report" in raw && raw.report) {
    return raw.report;
  }
  return raw as TargetCoverageReport;
}

export async function fetchCrashes(): Promise<CrashSummary[]> {
  const raw = await request<{ crashes?: CrashSummary[] } | CrashSummary[]>("/crashes");
  if (Array.isArray(raw)) {
    return raw;
  }
  return raw.crashes ?? [];
}

export async function fetchCrashHex(
  crashId: string,
  offset?: number,
  len?: number
): Promise<{ total_bytes: number; hex_rows: HexRow[] }> {
  const params = new URLSearchParams();
  if (offset !== undefined) {
    params.set("offset", String(offset));
  }
  if (len !== undefined) {
    params.set("len", String(len));
  }
  const query = params.toString();
  return request(`/crashes/${encodeURIComponent(crashId)}/hex${query ? `?${query}` : ""}`);
}

export function crashDownloadUrl(crashId: string): string {
  return `/api/v1/crashes/${encodeURIComponent(crashId)}/download`;
}

export async function replayCrash(crashId: string, runs?: number): Promise<ReplayReport> {
  const params = new URLSearchParams();
  if (runs !== undefined) {
    params.set("runs", String(runs));
  }
  const query = params.toString();
  return request(
    `/crashes/${encodeURIComponent(crashId)}/replay${query ? `?${query}` : ""}`,
    { method: "POST" }
  );
}

export async function minimizeCrash(crashId: string): Promise<MinimizeReport> {
  return request(`/crashes/${encodeURIComponent(crashId)}/minimize`, { method: "POST" });
}

export async function bisectCrash(
  crashId: string,
  goodRev?: string,
  badRev?: string
): Promise<{ status?: string; found?: boolean; culprit_commit?: string | null }> {
  return request(`/crashes/${encodeURIComponent(crashId)}/bisect`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ good_rev: goodRev, bad_rev: badRev }),
  });
}

export async function fetchCrashSarif(crashId: string): Promise<{ sarif: unknown }> {
  return request(`/crashes/${encodeURIComponent(crashId)}/sarif`);
}

export async function fetchCrashDetail(crashId: string): Promise<CrashRecord> {
  const raw = await request<CrashRecord | { crash: CrashRecord; capabilities?: unknown }>(
    `/crashes/${encodeURIComponent(crashId)}`
  );
  if (raw && typeof raw === "object" && "crash" in raw && raw.crash) {
    return {
      ...raw.crash,
      ...(raw.capabilities ? { capabilities: raw.capabilities } : {}),
    } as CrashRecord;
  }
  return raw as CrashRecord;
}

export async function fetchCorpus(
  targetId: string,
  offset?: number,
  limit?: number
): Promise<{ total: number; seeds: SeedEntry[] }> {
  const params = new URLSearchParams();
  if (offset !== undefined) {
    params.set("offset", String(offset));
  }
  if (limit !== undefined) {
    params.set("limit", String(limit));
  }
  const query = params.toString();
  const raw = await request<{ total?: number; seeds?: SeedEntry[] } | SeedEntry[]>(
    `/corpus/${encodeURIComponent(targetId)}${query ? `?${query}` : ""}`
  );
  if (Array.isArray(raw)) {
    return { total: raw.length, seeds: raw };
  }
  const seeds = raw.seeds ?? [];
  return { total: raw.total ?? seeds.length, seeds };
}

export async function injectSeed(
  targetId: string,
  filename: string,
  contentB64: string
): Promise<SeedEntry> {
  return request(`/corpus/${encodeURIComponent(targetId)}/inject`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ filename, content_b64: contentB64 }),
  });
}

export async function minimizeCorpus(targetId: string): Promise<CorpusMinimizeResult> {
  const raw = await request<any>(
    `/corpus/${encodeURIComponent(targetId)}/minimize`,
    { method: "POST" }
  );
  const s = raw.stats ?? raw.result ?? raw;
  return {
    ...s,
    minimized_count: s.after_count ?? s.minimized_count,
  } as CorpusMinimizeResult;
}

export async function fetchDict(targetId: string): Promise<{ content: string }> {
  const raw = await request<{ content?: string; dict?: string }>(
    `/dict/${encodeURIComponent(targetId)}`
  );
  return { content: raw.content ?? raw.dict ?? "" };
}

export async function saveDict(targetId: string, content: string): Promise<{ saved: boolean }> {
  return request(`/dict/${encodeURIComponent(targetId)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content, dict: content }),
  });
}

export async function triggerAiBoost(
  targetId: string,
  mode: "seeds" | "evolve"
): Promise<{ job_id?: string; status: string }> {
  return request(`/boost/${encodeURIComponent(targetId)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode }),
  });
}

export async function fetchHistoryCampaigns(): Promise<HistoryCampaign[]> {
  const raw = await request<{ campaigns?: HistoryCampaign[] } | HistoryCampaign[]>(
    "/history/campaigns"
  );
  if (Array.isArray(raw)) {
    return raw;
  }
  return raw.campaigns ?? [];
}

export async function fetchCampaignReplay(id: string): Promise<CampaignReplay> {
  const raw = await request<{ replay?: CampaignReplay } | CampaignReplay>(
    `/history/campaigns/${encodeURIComponent(id)}/replay`
  );
  if (raw && typeof raw === "object" && "replay" in raw && raw.replay) {
    return raw.replay;
  }
  return raw as CampaignReplay;
}

export async function fetchCampaignDiff(base: string, compare: string): Promise<CampaignDiff> {
  const raw = await request<{ diff?: CampaignDiff } | CampaignDiff>(
    `/history/diff?base=${encodeURIComponent(base)}&compare=${encodeURIComponent(compare)}`
  );
  if (raw && typeof raw === "object" && "diff" in raw && raw.diff) {
    return raw.diff;
  }
  return raw as CampaignDiff;
}

export async function fetchFleet(): Promise<FleetStatus> {
  return request("/fleet");
}

export async function assignFleetLane(
  hostId: string,
  targetId: string,
  laneId: string,
  workers: number
): Promise<{ lane_id: string; host_id: string; workers: number }> {
  return request(`/fleet/assign`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host_id: hostId, target_id: targetId, lane_id: laneId, workers }),
  });
}

export interface CrashTriageReport {
  ok: boolean;
  verdict: "true_bug" | "likely_false_crash" | "needs_review" | string;
  crash_frame_in_harness?: boolean;
  false_crash_score?: number;
  confidence?: number;
  top_frame?: string;
  suggested_harness_guards?: string[];
  fallback?: boolean;
}

export async function triageCrash(crashId: string): Promise<CrashTriageReport> {
  return request(`/crashes/${encodeURIComponent(crashId)}/triage`, { method: "POST" });
}

export function campaignExportUrl(): string {
  const token = getAuthToken();
  if (token) {
    return `${API_BASE}/campaign/export?token=${encodeURIComponent(token)}`;
  }
  return `${API_BASE}/campaign/export`;
}

export function prometheusMetricsUrl(): string {
  const token = getAuthToken();
  if (token) {
    return `${API_BASE}/metrics/prometheus?token=${encodeURIComponent(token)}`;
  }
  return `${API_BASE}/metrics/prometheus`;
}

export interface CrashAdvisoryReport {
  ok: boolean;
  crash_id?: string;
  error_kind?: string;
  sanitizer?: string;
  access_type?: string;
  exploitability: "EXPLOITABLE" | "PROBABLY_EXPLOITABLE" | "DOS_ONLY" | "UNKNOWN" | string;
  cwe_id: string;
  cwe_title: string;
  cvss_estimate: number;
  cvss_vector?: string;
  rationale?: string;
  remediation_steps?: string[];
  advisory_markdown: string;
  error?: string | null;
}

export async function fetchCrashAdvisory(crashId: string): Promise<CrashAdvisoryReport> {
  return request(`/crashes/${encodeURIComponent(crashId)}/advisory`, { method: "POST" });
}

export interface BanditScheduleReport {
  ok: boolean;
  total_cores: number;
  total_rounds: number;
  exploration_c?: number;
  rebalanced: boolean;
  decisions: Array<{
    target_id: string;
    previous_cores: number;
    recommended_cores: number;
    delta_cores: number;
    reward_score: number;
    ucb1_score: number;
    energy_share: number;
    rationale: string;
  }>;
  error?: string | null;
}

export async function fetchBanditSchedule(totalCores?: number): Promise<BanditScheduleReport> {
  return request(`/scheduler/bandit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(totalCores !== undefined ? { total_cores: totalCores } : {}),
  });
}

export interface CrashRootCauseReport {
  ok: boolean;
  category: string;
  confidence: number;
  crash_file?: string | null;
  crash_line?: number | null;
  crash_function?: string | null;
  offending_statement: string;
  explanation: string;
  suggested_guard: string;
  unified_diff_hint: string;
  cwe_id: string;
  markdown?: string;
  fallback?: boolean;
  error?: string | null;
}

export async function fetchCrashRootCause(crashId: string): Promise<CrashRootCauseReport> {
  return request(`/crashes/${encodeURIComponent(crashId)}/root-cause`, { method: "POST" });
}

export interface SeedEnergyEntry {
  filename: string;
  size_bytes: number;
  sha256: string;
  entropy_bits: number;
  distinct_bytes: number;
  printable_ratio: number;
  is_duplicate: boolean;
  energy_score: number;
  tier: "HOT" | "WARM" | "COLD" | "PRUNE" | string;
}

export interface CorpusEnergyReport {
  ok: boolean;
  corpus_dir: string;
  total_seeds: number;
  unique_seeds: number;
  duplicate_seeds: number;
  hot_count: number;
  prune_count: number;
  entries: SeedEnergyEntry[];
  fallback?: boolean;
  error?: string | null;
}

export async function fetchCorpusEnergy(targetId: string): Promise<CorpusEnergyReport> {
  return request(`/corpus/${encodeURIComponent(targetId)}/energy`);
}

export interface BranchSeedsReport {
  ok: boolean;
  corpus_dir: string;
  constraints_found: number;
  seeds_written: number;
  seed_filenames: string[];
  fallback?: boolean;
  error?: string | null;
}

export async function synthesizeBranchSeeds(
  targetId: string,
  maxSeeds: number = 32,
): Promise<BranchSeedsReport> {
  return request(`/corpus/${encodeURIComponent(targetId)}/branch-seeds`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ max_seeds: maxSeeds }),
  });
}

/* Queue and folder picker endpoints */

export async function fetchQueue(): Promise<QueueSnapshot> {
  return request("/queue");
}

export async function addQueueSource(payload: {
  path: string;
  label?: string;
  watch_enabled?: boolean;
}): Promise<QueueSource> {
  return request("/queue/sources", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function removeQueueSource(sourceId: string): Promise<{ ok: boolean }> {
  return request(`/queue/sources/${encodeURIComponent(sourceId)}`, { method: "DELETE" });
}

export async function rescanQueueSource(sourceId: string): Promise<QueueSnapshot> {
  return request(`/queue/sources/${encodeURIComponent(sourceId)}/rescan`, { method: "POST" });
}

export async function patchQueueItem(
  itemId: string,
  patch: {
    priority?: number;
    enabled?: boolean;
    pinned_workers?: number | null;
    status?: QueueItemStatus;
  }
): Promise<QueueItem> {
  return request(`/queue/items/${encodeURIComponent(itemId)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
}

export async function retryQueueItem(itemId: string): Promise<QueueItem> {
  return request(`/queue/items/${encodeURIComponent(itemId)}/retry`, { method: "POST" });
}

export async function updateQueuePolicy(
  policy: Partial<QueueSchedulePolicy>
): Promise<QueueSchedulePolicy> {
  return request("/queue/policy", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(policy),
  });
}

export async function browseServerFs(path?: string): Promise<FsBrowseResponse> {
  return request(`/fs/browse${path ? `?path=${encodeURIComponent(path)}` : ""}`);
}

/* BYOK provider endpoints. API keys are sent in request bodies only and are never logged. */

export async function fetchProviders(): Promise<ProviderStatusEntry[]> {
  const raw = await request<ProviderStatusEntry[] | { providers?: ProviderStatusEntry[] }>(
    "/providers"
  );
  if (Array.isArray(raw)) {
    return raw;
  }
  return raw.providers ?? [];
}

export async function saveProvider(payload: {
  id: string;
  label: string;
  base_url: string;
  protocol: string;
  default_model?: string | null;
  api_key?: string;
}): Promise<ProviderStatusEntry> {
  return request("/providers", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function deleteProvider(providerId: string): Promise<{ ok: boolean }> {
  return request(`/providers/${encodeURIComponent(providerId)}`, { method: "DELETE" });
}

export async function testProvider(
  providerId: string,
  payload?: { base_url?: string; api_key?: string }
): Promise<ProviderTestResult> {
  return request(`/providers/${encodeURIComponent(providerId)}/test`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload ?? {}),
  });
}

/* Unified seed synthesis endpoints */

export async function runSeedSynthesis(
  targetId: string,
  payload: {
    engine: SynthesisEngineId;
    max_seeds?: number;
    provider_id?: string;
    model?: string;
    blocker_file?: string;
    blocker_line?: number;
    blocker_kind?: string;
  }
): Promise<SynthesisRunRecord> {
  return request(`/synthesis/${encodeURIComponent(targetId)}/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function fetchSynthesisRecommendation(
  targetId: string
): Promise<SynthesisRecommendation> {
  return request(`/synthesis/${encodeURIComponent(targetId)}/recommend`);
}

export async function fetchSynthesisHistory(targetId?: string): Promise<SynthesisRunRecord[]> {
  const raw = await request<SynthesisRunRecord[] | { runs?: SynthesisRunRecord[] }>(
    `/synthesis/history${targetId ? `?target_id=${encodeURIComponent(targetId)}` : ""}`
  );
  if (Array.isArray(raw)) {
    return raw;
  }
  return raw.runs ?? [];
}
export * from "./apiV3";
