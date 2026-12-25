export type TabId =
  | "overview"
  | "queue"
  | "coverage"
  | "crashes"
  | "corpus"
  | "synthesis"
  | "compare"
  | "nodes";

export interface GlossaryEntry {
  key: string;
  term: string;
  category:
    | "status"
    | "telemetry"
    | "crashes"
    | "coverage"
    | "corpus"
    | "synthesis"
    | "queue";
  summary: string;
  detail: string;
}

export interface ShortcutEntry {
  keys: string;
  action: string;
}

export interface TabContextCopy {
  id: TabId;
  label: string;
  purpose: string;
  connectsTo: string;
}

export const GLOSSARY: Record<string, GlossaryEntry> = {
  stream_live: {
    key: "stream_live",
    term: "Stream live",
    category: "status",
    summary: "The worker is streaming results in real time.",
    detail:
      "Watch the live counters move. Values refresh at 5 Hz while the campaign runs.",
  },
  stream_reconnecting: {
    key: "stream_reconnecting",
    term: "Stream reconnecting",
    category: "status",
    summary: "The live connection dropped and is trying to reconnect.",
    detail:
      "Telemetry may pause for a few seconds. The worker keeps running in the background.",
  },
  stream_offline: {
    key: "stream_offline",
    term: "Stream offline",
    category: "status",
    summary: "No live connection is active for this worker.",
    detail:
      "Open the logs drawer to see the last recorded output. Reconnect to resume live updates.",
  },
  runner_running: {
    key: "runner_running",
    term: "Runner running",
    category: "status",
    summary: "The fuzzer is actively executing test cases.",
    detail:
      "Execs per sec and coverage should keep climbing. Pause with Space to hold progress.",
  },
  runner_idle: {
    key: "runner_idle",
    term: "Runner idle",
    category: "status",
    summary: "The runner is up but not executing cases.",
    detail:
      "Start a campaign or load a queue to give it work. Idle runners burn no CPU.",
  },
  runner_paused: {
    key: "runner_paused",
    term: "Runner paused",
    category: "status",
    summary: "The runner is paused and holding its current state.",
    detail:
      "Press Space to resume. Paused runners keep their corpus and coverage counters.",
  },
  runner_replay: {
    key: "runner_replay",
    term: "Runner replay",
    category: "status",
    summary: "The runner is replaying a saved crash to confirm it.",
    detail:
      "Replay runs the exact failing inputs. A stable replay means the crash is reproducible.",
  },
  bwrap_sandbox: {
    key: "bwrap_sandbox",
    term: "bwrap sandbox",
    category: "status",
    summary: "Executions run inside a bubblewrap sandbox.",
    detail:
      "The sandbox isolates each execution. Disable it only for trusted local targets.",
  },
  execs_per_sec: {
    key: "execs_per_sec",
    term: "Execs per sec",
    category: "telemetry",
    summary: "How many executions the runner completes each second.",
    detail:
      "Higher is better. Watch for drops below 50k that point to slow or blocked executions.",
  },
  total_execs: {
    key: "total_execs",
    term: "Total execs",
    category: "telemetry",
    summary: "The running total of executions since the campaign started.",
    detail:
      "This number only grows. Use it to compare total work across campaigns of different lengths.",
  },
  cov_edges: {
    key: "cov_edges",
    term: "Coverage edges",
    category: "coverage",
    summary: "The number of distinct branch edges the fuzzer has hit.",
    detail:
      "Coverage grows fast early then plateaus. A flat line for minutes means the fuzzer is stuck.",
  },
  features: {
    key: "features",
    term: "Features",
    category: "telemetry",
    summary: "The hash features the fuzzer uses to decide what is new.",
    detail:
      "More features means more diverse inputs. Watch this climb alongside coverage edges.",
  },
  stability_pct: {
    key: "stability_pct",
    term: "Stability",
    category: "telemetry",
    summary: "How consistently a crash reproduces across repeated runs.",
    detail:
      "Above 90 percent is a real crash. Below 50 percent is likely a flaky or false crash.",
  },
  plateau_secs: {
    key: "plateau_secs",
    term: "Plateau seconds",
    category: "telemetry",
    summary: "How long coverage has gone without any new edges.",
    detail:
      "Over 600 seconds means the fuzzer is stuck. Try a new seed, a bigger corpus, or a different policy.",
  },
  anomalies: {
    key: "anomalies",
    term: "Anomalies",
    category: "telemetry",
    summary: "Runs that behaved abnormally, like a crash or a hang.",
    detail:
      "Each anomaly is worth a look. Click one to see the offending input and the worker logs.",
  },
  severity: {
    key: "severity",
    term: "Severity",
    category: "crashes",
    summary: "How dangerous a crash looks, from low to critical.",
    detail:
      "Critical means memory corruption or a possible RCE. Triage criticals first.",
  },
  false_crash_risk: {
    key: "false_crash_risk",
    term: "False crash risk",
    category: "crashes",
    summary: "How likely a crash is a false positive from the sanitizer.",
    detail:
      "High risk usually means a sanitizer bug, not a real flaw. Replay before filing.",
  },
  reproducibility_pct: {
    key: "reproducibility_pct",
    term: "Reproducibility",
    category: "crashes",
    summary: "How often the crash reproduces when you replay its inputs.",
    detail:
      "Replay 5 times. At least 4 hits means the crash is solid and ready for triage.",
  },
  replay_5x: {
    key: "replay_5x",
    term: "Replay 5x",
    category: "crashes",
    summary: "Replay a crash five times to confirm it reproduces.",
    detail:
      "Use this before trusting a crash. A crash that never replays is not actionable.",
  },
  minimize_crash: {
    key: "minimize_crash",
    term: "Minimize crash",
    category: "crashes",
    summary: "Shrink a crashing input down to the smallest trigger.",
    detail:
      "A minimal input is easier to read and share. Aim for a few bytes, not a huge file.",
  },
  git_bisect: {
    key: "git_bisect",
    term: "Git bisect",
    category: "crashes",
    summary: "Use git to find the commit that introduced the crash.",
    detail:
      "Run this once the crash is confirmed. It narrows the fix to a single commit.",
  },
  root_cause: {
    key: "root_cause",
    term: "Root cause",
    category: "crashes",
    summary: "The underlying bug that produced the crash.",
    detail:
      "Fix the root cause, not the symptom. Trace the crash back to the faulty line of code.",
  },
  security_advisory: {
    key: "security_advisory",
    term: "Security advisory",
    category: "crashes",
    summary: "A report you send to the project when a real flaw is found.",
    detail:
      "Write this for external bugs. Keep it factual and reproducible, without hype.",
  },
  sarif_export: {
    key: "sarif_export",
    term: "SARIF export",
    category: "crashes",
    summary: "Export crashes in SARIF for CI and static analysis tools.",
    detail:
      "Use this to feed results into your pipeline. SARIF is the standard format for findings.",
  },
  static_reachable: {
    key: "static_reachable",
    term: "Static reachable",
    category: "coverage",
    summary: "Code the static analysis says can ever run.",
    detail:
      "This is your coverage ceiling. Dynamic coverage can never exceed it.",
  },
  dynamically_hit: {
    key: "dynamically_hit",
    term: "Dynamically hit",
    category: "coverage",
    summary: "Code the fuzzer actually executed during a run.",
    detail:
      "This is what you want to push toward the static reachable number. The gap is your open work.",
  },
  line_coverage_pct: {
    key: "line_coverage_pct",
    term: "Line coverage",
    category: "coverage",
    summary: "The share of executable lines the fuzzer has executed.",
    detail:
      "Aim for the highest stable number. Coverage above 80 percent usually means few blind spots.",
  },
  blocker_hotspot: {
    key: "blocker_hotspot",
    term: "Blocker hotspot",
    category: "coverage",
    summary: "A block with high crash potential that needs a fuzzing blocker.",
    detail:
      "Add a blocker here to focus the fuzzer. Hotspots are where real bugs hide.",
  },
  corpus_count: {
    key: "corpus_count",
    term: "Corpus count",
    category: "corpus",
    summary: "How many seed inputs are in the corpus.",
    detail:
      "More seeds mean more starting points. Quality beats quantity, so prune duplicates.",
  },
  seed_entropy: {
    key: "seed_entropy",
    term: "Seed entropy",
    category: "corpus",
    summary: "How varied the seed inputs are in structure.",
    detail:
      "High entropy covers more paths. Low entropy means the fuzzer starts from narrow inputs.",
  },
  fuzz_dict: {
    key: "fuzz_dict",
    term: "Fuzz dictionary",
    category: "corpus",
    summary: "A list of known tokens the fuzzer can inject into inputs.",
    detail:
      "Add tokens like magic numbers and headers. A good dictionary speeds up parsing a lot.",
  },
  corpus_minimize: {
    key: "corpus_minimize",
    term: "Corpus minimize",
    category: "corpus",
    summary: "Trim the corpus to the most useful, non-duplicate seeds.",
    detail:
      "Run this periodically. A lean corpus stays fast and keeps the fuzzer exploring.",
  },
  seed_energy: {
    key: "seed_energy",
    term: "Seed energy",
    category: "corpus",
    summary: "How much mutation effort each seed gets.",
    detail:
      "High energy seeds get fuzzed harder. Low energy seeds are kept for later exploration.",
  },
  corpus_sync: {
    key: "corpus_sync",
    term: "Corpus sync",
    category: "corpus",
    summary: "Keep the corpus in sync across workers or runs.",
    detail:
      "Sync so every worker shares new seeds. This keeps parallel fuzzers working together.",
  },
  branch_magic: {
    key: "branch_magic",
    term: "Branch magic",
    category: "synthesis",
    summary: "Synthesize inputs that hit specific branch conditions.",
    detail:
      "Use this to force hard-to-reach code. It targets the branches that hide the worst bugs.",
  },
  concolic_crc32: {
    key: "concolic_crc32",
    term: "Concolic CRC32",
    category: "synthesis",
    summary: "Use a CRC32 check to solve equality constraints quickly.",
    detail:
      "This cracks checksums and magic numbers. It is fast and works well on format checks.",
  },
  grammar_infill: {
    key: "grammar_infill",
    term: "Grammar infill",
    category: "synthesis",
    summary: "Fill in input fields using a known grammar or schema.",
    detail:
      "Give it the schema and it produces valid fields. This bypasses validation that blocks random fuzzing.",
  },
  llm_g2fuzz: {
    key: "llm_g2fuzz",
    term: "LLM generation to fuzz",
    category: "synthesis",
    summary: "Use an LLM to generate structured inputs for fuzzing.",
    detail:
      "Feed the LLM the target format. It produces realistic inputs that random mutation cannot.",
  },
  byok_providers: {
    key: "byok_providers",
    term: "Bring your own key providers",
    category: "synthesis",
    summary: "Point synthesis at your own API keys for model providers.",
    detail:
      "Add your keys to use external models. Do not ship keys in the repo or commit files.",
  },
  queue_watch: {
    key: "queue_watch",
    term: "Queue watch",
    category: "queue",
    summary: "Watch the build queue and see what is next to run.",
    detail:
      "Keep this open while building. It shows pending, running, and finished builds at a glance.",
  },
  build_pool: {
    key: "build_pool",
    term: "Build pool",
    category: "queue",
    summary: "The set of builds queued for fuzzing.",
    detail:
      "Add builds here to fuzz them in order. A bigger pool means less idle time between builds.",
  },
  policy_fair: {
    key: "policy_fair",
    term: "Fair policy",
    category: "queue",
    summary: "Give every build an equal share of fuzzing time.",
    detail:
      "Use this when all builds matter equally. It ignores past results and rotates evenly.",
  },
  policy_ucb1: {
    key: "policy_ucb1",
    term: "UCB1 policy",
    category: "queue",
    summary: "Balance exploring new builds with exploiting promising ones.",
    detail:
      "UCB1 is the default. It spends more time on builds that keep finding crashes.",
  },
  policy_manual: {
    key: "policy_manual",
    term: "Manual policy",
    category: "queue",
    summary: "Pick builds by hand instead of letting the policy decide.",
    detail:
      "Use this to focus on one build. Drag builds to reorder them in the queue.",
  },
  a12_effect_size: {
    key: "a12_effect_size",
    term: "A12 effect size",
    category: "queue",
    summary: "How much a build improves the goal when added to the queue.",
    detail:
      "Higher effect size means more value. The policy adds the build with the best size first.",
  },
};

export const GLOSSARY_LIST: GlossaryEntry[] = Object.values(GLOSSARY);

export const KEYBOARD_SHORTCUTS: ShortcutEntry[] = [
  { keys: "1", action: "Switch to the Overview tab" },
  { keys: "2", action: "Switch to the Queue tab" },
  { keys: "3", action: "Switch to the Coverage tab" },
  { keys: "4", action: "Switch to the Crashes tab" },
  { keys: "5", action: "Switch to the Corpus tab" },
  { keys: "6", action: "Switch to the Seed Synthesis tab" },
  { keys: "7", action: "Switch to the Compare tab" },
  { keys: "8", action: "Switch to the Nodes tab" },
  { keys: "/", action: "Focus the search or filter box" },
  { keys: "L", action: "Toggle the raw worker logs drawer" },
  { keys: "Space", action: "Pause or resume the active campaign" },
  { keys: "[", action: "Toggle the left workspace rail" },
  { keys: "?", action: "Open the glossary and shortcuts dialog" },
];

export const TAB_CONTEXT: Record<TabId, TabContextCopy> = {
  overview: {
    id: "overview",
    label: "Overview",
    purpose:
      "See the live campaign, core telemetry, and the runner status in one place.",
    connectsTo: "queue",
  },
  queue: {
    id: "queue",
    label: "Queue",
    purpose:
      "Manage the build pool, pick a scheduling policy, and watch the build queue.",
    connectsTo: "overview",
  },
  coverage: {
    id: "coverage",
    label: "Coverage",
    purpose:
      "Compare static reachable code against what the fuzzer actually hit.",
    connectsTo: "corpus",
  },
  crashes: {
    id: "crashes",
    label: "Crashes",
    purpose:
      "Triage crashes, confirm reproducibility, and export findings for the team.",
    connectsTo: "compare",
  },
  corpus: {
    id: "corpus",
    label: "Corpus",
    purpose:
      "Inspect seeds, tune entropy and energy, and keep the corpus in sync.",
    connectsTo: "coverage",
  },
  synthesis: {
    id: "synthesis",
    label: "Seed Synthesis",
    purpose:
      "Generate structured inputs with grammar, concolic solving, or an LLM.",
    connectsTo: "corpus",
  },
  compare: {
    id: "compare",
    label: "Compare",
    purpose:
      "Diff two builds or two runs side by side to see what changed.",
    connectsTo: "crashes",
  },
  nodes: {
    id: "nodes",
    label: "Nodes",
    purpose:
      "Inspect connected worker hosts, distributed throughput, and UCB1 core allocation.",
    connectsTo: "overview",
  },
};

export function getGlossaryEntry(key: string): GlossaryEntry | undefined {
  return GLOSSARY[key];
}
