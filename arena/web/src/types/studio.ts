// arena/web/src/types/studio.ts

export type StudioMode = "create" | "arena";

export type StudioJobKind = "rank" | "fuzz" | "repair" | "improve_from_arena";

export type StudioJobStatus = "idle" | "queued" | "running" | "completed" | "failed" | "cancelled";

export interface StudioJobSpec {
  job_id: string;
  kind: StudioJobKind;
  source_dir: string;
  languages: string[];
  provider_id?: string;
  model?: string;
  max_targets: number;
  max_repair_attempts: number;
  budget_usd: number;
  auto_enqueue: boolean;
  target_id?: string;
  guidance?: string;
  selected_symbols: string[];
  harness_code?: string;
  compiler_error?: string;
}

export interface PipelineStageEvent {
  job_id: string;
  target_id?: string;
  stage: string;
  status: string;
  message: string;
  progress_pct: number;
  ts_ms: number;
}

export interface RepairAttemptDiff {
  attempt: number;
  compiler_error: string;
  unified_diff: string;
  harness_code: string;
  passed: boolean;
  model: string;
  ts_ms: number;
}

export interface LlmUsageTotals {
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  estimated_cost_usd: number;
  model: string;
  provider_id: string;
}

export interface RankingCandidate {
  symbol: string;
  file: string;
  line: number;
  language: string;
  risk_score: number;
  complexity: number;
  sink_matches: string[];
  reachable: boolean;
  signature: string;
  summary: string;
}

export interface StudioTargetArtifact {
  target_id: string;
  symbol: string;
  language: string;
  stage: string;
  harness_code: string;
  source_code: string;
  build_sh: string;
  dockerfile: string;
  project_yaml: string;
  callers: string[];
  diagnostics: string[] | string;
  repairs: RepairAttemptDiff[];
  seeds_count: number;
  dict_entries: string[];
  compliance_ok: boolean;
  compliance_notes: string[] | string;
  harness_path?: string;
  corpus_dir?: string;
  dict_path?: string;
}

export interface StudioRunFolder {
  id: string;
  name: string;
  path: string;
  created_at_ms: number;
  target_count: number;
  languages: string[];
  has_oss_fuzz: boolean;
}

export interface StudioStateSnapshot {
  mode: StudioMode;
  exec_enabled: boolean;
  active_job_id?: string;
  job_status: StudioJobStatus;
  stage: string;
  usage: LlmUsageTotals;
  candidates: RankingCandidate[];
  targets: StudioTargetArtifact[];
  events: PipelineStageEvent[];
  loaded_run_dir?: string;
}

export interface StudioHandoffRequest {
  target_id: string;
  harness_path?: string;
  harness_code?: string;
  language: string;
  corpus_dir?: string;
  dict_entries?: string[];
  switch_to_arena?: boolean;
}

export interface StudioHandoffResponse {
  ok: boolean;
  queue_item_id?: string;
  target_id: string;
  message: string;
}

export interface ImproveFromArenaRequest {
  target_id: string;
  provider_id?: string;
  model?: string;
  guidance?: string;
}

export interface ImproveFromArenaResponse {
  ok: boolean;
  target_id: string;
  guidance: string;
  job_spec: StudioJobSpec;
  blocker_count: number;
  partial_branch_count: number;
}