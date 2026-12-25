export type Language = "c" | "cpp" | "python" | "go" | "rust" | "js" | "ts" | "kotlin" | "swift";

export type EngineKind = "lib_fuzzer" | "afl_pp" | "atheris" | "go_fuzz" | "cargo_fuzz" | "jazzer_js" | "kotlin_jazzer" | "swift_lib_fuzzer";

export type CampaignState = "idle" | "running" | "paused" | "stopping" | "completed" | "replaying";

export type WorkerState = "starting" | "running" | "paused" | "stopped" | "crashed" | "error";

export type QueueItemStatus = "pending" | "building" | "ready" | "running" | "paused" | "completed" | "failed";

export type QueuePolicyMode = "fair_time_slice" | "ucb1_adaptive" | "manual_pin";

export type ProviderProtocol = "open_ai" | "anthropic" | "gemini";

export type SynthesisEngineId = "branch_magic" | "concolic_crc32" | "grammar_infill" | "llm_g2fuzz";

export type AnomalyKind = "plateau" | "oom_spike" | "timeout_spike" | "leak_detected" | "low_stability" | "worker_crash_loop";

export interface AnomalyFlag {
  kind: AnomalyKind;
  severity: string;
  worker_id: string | null;
  message: string;
  ts_ms: number;
}

export interface WorkerTelemetry {
  worker_id: string;
  host_id: string;
  target_id: string;
  lane_id: string;
  engine: EngineKind;
  language: Language;
  state: WorkerState;
  execs_per_sec: number;
  total_execs: number;
  cov_edges: number;
  features: number;
  corpus_count: number;
  corpus_bytes: number;
  rss_mb: number;
  cpu_pct: number;
  stability_pct: number;
  oom_count: number;
  timeout_count: number;
  leak_count: number;
  ts_ms?: number;
}

export interface AggregateTelemetry {
  execs_per_sec: number;
  total_execs: number;
  cov_edges: number;
  features: number;
  corpus_count: number;
  corpus_bytes: number;
  unique_crashes: number;
  stability_pct: number;
  plateau_secs: number;
  anomalies: AnomalyFlag[];
  state?: CampaignState;
  elapsed_secs?: number;
  duration_limit_secs?: number;
  updatedAt?: number;
}

export interface LogLine {
  ts_ms: number;
  host_id: string;
  worker_id: string;
  stream: string;
  text: string;
}

export interface CrashSummary {
  id: string;
  signature: string;
  target_id: string;
  lane_id: string;
  host_id: string;
  severity: string;
  is_security_impact: boolean;
  error_kind: string;
  top_frame: string;
  reproducibility_pct: number;
  false_crash_risk: string;
  count: number;
  first_seen_ms: number;
  culprit_commit: string | null;
}

export interface CrashRecord {
  summary: CrashSummary;
  stack_trace: string;
  payload_b64: string;
  id?: string;
  signature?: string;
  payload_hex_preview?: string;
  artifact_path?: string;
  minimized_path?: string | null;
}

export interface HexRow {
  offset: number;
  bytes: number[];
  ascii: string;
  hex_bytes?: string[];
}

export interface LineHeat {
  line: number;
  hits: number;
  file?: string;
  coverage?: number;
  is_covered?: boolean;
}

export interface LineOverlay {
  file: string;
  line: number;
  is_covered: boolean;
  hits?: number;
}

export interface FileCoverageSummary {
  file: string;
  covered_lines: number;
  executable_lines: number;
  coverage_pct: number;
  blocker_count: number;
  lines?: LineOverlay[];
}

export interface FileCoverageOverlay {
  file: string;
  covered_lines?: number;
  executable_lines?: number;
  coverage_pct?: number;
  blocker_count?: number;
  lines: LineOverlay[];
}

export interface BlockerHotspot {
  file: string;
  start_line: number;
  end_line: number;
  block_id: number;
  coverage: number;
  cost: number;
  line?: number;
  function_name?: string;
  blocker_kind?: string;
  uncovered_descendants?: number;
  priority_score?: number;
  is_unreached?: boolean;
}

export interface TargetCoverageReport {
  target_id: string;
  lane_id: string;
  files: FileCoverageSummary[];
  total_covered_lines: number;
  total_executable_lines: number;
  total_coverage_pct: number;
  blockers: BlockerHotspot[];
  static_reachable_functions?: number;
  dynamically_hit_functions?: number;
  line_coverage_pct?: number;
}

export interface SeedEntry {
  id: string;
  name: string;
  sha256: string;
  bytes: number;
  covered_lines: number;
  is_seed: boolean;
  filename?: string;
  size_bytes?: number;
  lane_id?: string;
  modified_ms?: number;
  preview?: string;
  preview_ascii?: string;
  entropy?: number;
}

export interface CorpusMinimizeStats {
  before_count: number;
  after_count: number;
  before_bytes: number;
  after_bytes: number;
  method: string;
}

export interface CorpusMinimizeResult {
  original_count: number;
  minimized_count: number;
  minimized_sha256s: string[];
  ok?: boolean;
  before_count?: number;
  after_count?: number;
  before_bytes?: number;
  after_bytes?: number;
  method?: string;
  stats?: {
    before_count: number;
    after_count: number;
    before_bytes: number;
    after_bytes: number;
    method: string;
  };
}

export interface ReplayReport {
  target_id: string;
  lane_id: string;
  total: number;
  reproduced: number;
  coverage_gained: number;
  crashes_found: number;
  runs?: number;
  reliability_pct?: number;
  verified_signature?: string | null;
  error_kind?: string | null;
  stderr_tail?: string;
}

export interface MinimizeReport {
  input_sha256: string;
  original_bytes: number;
  minimized_bytes: number;
  minimized_input_b64: string;
  still_crashes: boolean;
  before_bytes?: number;
  after_bytes?: number;
  minimized_path?: string;
  method?: string;
  hex_rows?: HexRow[];
}

export interface BisectReport {
  crash_id: string;
  good_commit: string | null;
  bad_commit: string | null;
  culprit_commit: string | null;
  culprit_commit_msg: string | null;
  culprit_file: string | null;
  culprit_line: number | null;
  found: boolean;
  author?: string;
  date?: string;
  subject?: string;
  commits_tested?: number;
  log_tail?: string;
}

export interface HostCapabilities {
  num_cpus: number;
  total_ram_mb: number;
  avail_ram_mb: number;
  has_bwrap: boolean;
  languages: Language[];
  has_aflpp: boolean;
  has_llvm_cov: boolean;
}

export interface HostNodeStatus {
  host_id: string;
  online: boolean;
  last_heartbeat_ms: number;
  max_workers: number;
  active_workers: number;
  cpu_pct: number;
  ram_used_mb: number;
  ram_total_mb: number;
  execs_per_sec: number;
  capabilities: HostCapabilities;
}

export interface CampaignHeader {
  campaign_id: string;
  target_id: string;
  lane_id: string;
  language: Language;
  engine: EngineKind;
  state: CampaignState;
  elapsed_secs: number;
  duration_limit_secs: number;
  total_execs: number;
  cov_edges: number;
  corpus_count: number;
  unique_crashes: number;
  stability_pct: number;
  plateau_secs: number;
  anomalies: AnomalyFlag[];
  id?: string;
  name?: string;
  started_at_ms?: number;
  ended_at_ms?: number | null;
}

export interface TelemetryPoint {
  ts_ms: number;
  execs_per_sec: number;
  cov_edges: number;
  corpus_count: number;
  stability_pct: number;
  unique_crashes: number;
}

export interface CampaignReplay {
  campaign_id: string;
  target_id: string;
  lane_id: string;
  state: CampaignState;
  start_ms: number;
  end_ms: number;
  points: TelemetryPoint[];
  crashes: CrashSummary[];
  corpus_seeds: SeedEntry[];
  header?: {
    id: string;
    name: string;
    started_at_ms: number;
    ended_at_ms?: number | null;
    state: CampaignState;
    duration_limit_secs: number;
  };
  snapshots?: TelemetryPoint[];
}

export interface CampaignDiff {
  campaign_a_id: string;
  campaign_b_id: string;
  execs_delta: number;
  cov_edges_delta: number;
  corpus_count_delta: number;
  unique_crashes_delta: number;
  stability_delta: number;
  faster: boolean;
  more_coverage: boolean;
  base_id?: string;
  compare_id?: string;
  peak_cov_delta?: number;
  peak_features_delta?: number;
  peak_execs_per_sec_delta?: number;
  base_peak_cov?: number;
  compare_peak_cov?: number;
}

export interface TargetSpec {
  target_id: string;
  lane_id: string;
  language: Language;
  engine: EngineKind;
  source_path: string;
  build_command: string[];
  run_command: string[];
  timeout_ms: number;
  mem_limit_mb: number;
  duration_secs: number;
  workers: number;
  corpus_path: string | null;
  seed_paths: string[];
  id?: string;
  name?: string;
  coverage?: TargetCoverageReport | null;
}

export interface LaneSpec {
  lane_id: string;
  target_id: string;
  name: string;
  variant: string;
  base_commit: string | null;
  target: TargetSpec;
}

export interface StaticBlockerInput {
  file: string;
  start_line: number;
  end_line: number;
  block_id: number;
  coverage: number;
  cost: number;
}

export interface HealthResponse {
  status: string;
  version?: string;
  mode: "live" | "replay";
  auth_required: boolean;
  uptime_secs?: number;
}

export interface CampaignSnapshot {
  campaign: CampaignHeader | null;
  targets: TargetSpec[];
  mode: "live" | "replay";
  running: boolean;
  elapsed_secs: number;
  duration_limit_secs: number;
  worker_count: number;
  max_workers: number;
  mem_limit_mb: number;
  aggregate: AggregateTelemetry | null;
}

export interface FleetStatus {
  hosts: HostNodeStatus[];
}

export interface HistoryCampaign {
  id: string;
  campaign_id?: string;
  name?: string;
  campaign_name?: string;
  target_id?: string;
  created_at?: string;
  started_at?: string;
  started_ms?: number;
  ended_at_ms?: number | null;
  state?: CampaignState;
  duration_limit_secs?: number;
  total_execs?: number;
  cov_edges?: number;
  unique_crashes?: number;
}

export interface CorpusPageResponse {
  total: number;
  seeds: SeedEntry[];
}

export interface HexSliceResponse {
  total_bytes: number;
  hex_rows: HexRow[];
}

export interface QueueSource {
  id: string;
  path: string;
  label: string;
  watch_enabled: boolean;
  last_scan_ms: number;
  discovered_count: number;
  created_at_ms: number;
}

export interface QueueItem {
  id: string;
  source_id: string;
  batch_label: string;
  target_id: string;
  name: string;
  language: string;
  harness_path: string;
  binary_path: string | null;
  corpus_dir: string;
  source_files: string[];
  status: QueueItemStatus;
  priority: number;
  enabled: boolean;
  pinned_workers: number | null;
  build_log: string;
  last_error: string | null;
  execs_total: number;
  cov_edges: number;
  crashes_found: number;
  updated_at_ms: number;
}

export interface QueueSchedulePolicy {
  mode: QueuePolicyMode;
  time_slice_secs: number;
  build_concurrency: number;
  max_fuzz_workers: number;
}

export interface QueueSnapshot {
  sources: QueueSource[];
  items: QueueItem[];
  policy: QueueSchedulePolicy;
  building_count: number;
  ready_count: number;
  running_count: number;
  failed_count: number;
}

export interface FsBrowseEntry {
  name: string;
  path: string;
  is_dir: boolean;
  harness_count?: number;
}

export interface FsBrowseResponse {
  current_path: string;
  parent_path: string | null;
  entries: FsBrowseEntry[];
}

export interface ProviderStatusEntry {
  id: string;
  label: string;
  base_url: string;
  protocol: ProviderProtocol | string;
  category: string;
  description: string;
  requires_key: boolean;
  configured: boolean;
  key_detected: boolean;
  key_source: string;
  key_hint: string | null;
  default_model: string | null;
  is_custom: boolean;
}

export interface ProviderTestResult {
  ok: boolean;
  provider_id: string;
  http_status?: number;
  latency_ms: number;
  models: string[];
  error?: string | null;
}

export interface SynthesisSeedPreview {
  filename: string;
  size_bytes: number;
  sha256: string;
  hex_preview: string;
  ascii_preview: string;
  rationale?: string;
}

export type SynthesisSeed = SynthesisSeedPreview;

export interface SynthesisStageEvent {
  job_id: string;
  target_id: string;
  engine: SynthesisEngineId | string;
  stage: string;
  progress_pct: number;
  message: string;
  ts_ms: number;
}

export interface SynthesisRunRecord {
  id: string;
  target_id: string;
  engine: SynthesisEngineId | string;
  status: string;
  provider_id?: string | null;
  model?: string | null;
  blocker_file?: string | null;
  blocker_line?: number | null;
  corpus_before?: number;
  corpus_after?: number;
  seeds_added: number;
  constraints_found?: number;
  coverage_delta_edges?: number;
  duration_ms: number;
  created_at_ms: number;
  error?: string | null;
  seeds: SynthesisSeedPreview[];
  stages?: SynthesisStageEvent[];
}

export interface SynthesisRecommendation {
  target_id: string;
  recommended_engine: SynthesisEngineId;
  reason: string;
  plateau_secs: number;
  blocker_count: number;
  has_llm_provider: boolean;
}
