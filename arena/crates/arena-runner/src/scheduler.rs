use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, Mutex, RwLock};

use arena_core::manifest::{ArenaManifest, LaneSpec};
use arena_core::protocol::{
    CampaignState, ControlCommand, LogLine, WorkerState, WorkerTelemetry,
};
use crate::engines::{adapter_for, EngineEvent, FuzzEngineAdapter};
use crate::sandbox::{
    build_bwrap_argv, check_bwrap_available, sample_proc_stats, BwrapConfig, RunnerError,
    SandboxLimits,
};

const LOG_TAIL_LINES: usize = 200;

#[derive(Debug, Clone)]
pub enum RunnerOutputEvent {
    Telemetry(WorkerTelemetry),
    Log(LogLine),
    CrashArtifact {
        worker_id: String,
        target_id: String,
        lane_id: String,
        artifact_path: Option<PathBuf>,
        log_tail: String,
    },
    CampaignStateChanged(CampaignState),
}

#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub host_id: String,
    pub default_workers: usize,
    pub limits: SandboxLimits,
    pub work_root: PathBuf,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            host_id: "local".to_string(),
            default_workers: num_cpus::get().saturating_div(2).max(1),
            limits: SandboxLimits::default(),
            work_root: std::env::temp_dir(),
        }
    }
}


fn newest_afl_crash(dir: &Path) -> Option<PathBuf> {
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("README") || !path.is_file() {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        let newer = match &best {
            Some((t, _)) => mtime > *t,
            None => true,
        };
        if newer {
            best = Some((mtime, path));
        }
    }
    best.map(|(_, p)| p)
}

static REALLOC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn unique_worker_id(target_id: &str, lane_id: &str) -> String {
    let seq = REALLOC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{target_id}-{lane_id}-r{nanos}-{seq}")
}

/// Computes per-target signed worker deltas. Each target is floored at 1 when
/// `max_total` permits, and the total is trimmed down to `max_total` if needed.
pub fn compute_reallocation_plan(
    current: &HashMap<String, usize>,
    desired: &HashMap<String, usize>,
    max_total: usize,
) -> HashMap<String, isize> {
    let floor = if max_total >= desired.len() { 1 } else { 0 };
    let mut clamped: HashMap<String, usize> = desired
        .iter()
        .map(|(k, v)| (k.clone(), (*v).max(floor)))
        .collect();
    let total: usize = clamped.values().sum();
    if total > max_total && total > 0 {
        let scale = max_total as f64 / total as f64;
        let mut assigned = 0usize;
        for v in clamped.values_mut() {
            let scaled = ((*v as f64) * scale).floor() as usize;
            *v = scaled.max(floor);
            assigned += *v;
        }
        while assigned > max_total {
            let top = clamped
                .iter()
                .filter(|(_, v)| **v > floor)
                .max_by_key(|(_, v)| **v)
                .map(|(k, _)| k.clone());
            match top {
                Some(k) => {
                    if let Some(v) = clamped.get_mut(&k) {
                        *v -= 1;
                    }
                    assigned -= 1;
                }
                None => break,
            }
        }
    }
    clamped
        .into_iter()
        .map(|(k, v)| {
            let cur = current.get(&k).copied().unwrap_or(0) as isize;
            let delta = v as isize - cur;
            (k, delta)
        })
        .collect()
}

struct ActiveWorker {
    #[allow(dead_code)]
    worker_id: String,
    #[allow(dead_code)]
    target_id: String,
    #[allow(dead_code)]
    lane_id: String,
    pid: Option<u32>,
    state: WorkerState,
    cancel_tx: tokio::sync::oneshot::Sender<()>,
    task_handle: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
pub struct WorkerPool {
    manifest: Arc<ArenaManifest>,
    config: PoolConfig,
    state: Arc<RwLock<CampaignState>>,
    workers: Arc<Mutex<HashMap<String, ActiveWorker>>>,
    event_tx: mpsc::Sender<RunnerOutputEvent>,
    started_at: Arc<Mutex<Option<std::time::Instant>>>,
    duration_limit_secs: Arc<Mutex<u64>>,
    target_concurrency: Arc<Mutex<usize>>,
}

impl WorkerPool {
    pub fn new(
        manifest: ArenaManifest,
        config: PoolConfig,
        event_tx: mpsc::Sender<RunnerOutputEvent>,
    ) -> Self {
        Self {
            manifest: Arc::new(manifest),
            config,
            state: Arc::new(RwLock::new(CampaignState::Idle)),
            workers: Arc::new(Mutex::new(HashMap::new())),
            event_tx,
            started_at: Arc::new(Mutex::new(None)),
            duration_limit_secs: Arc::new(Mutex::new(0)),
            target_concurrency: Arc::new(Mutex::new(0)),
        }
    }

    pub async fn current_state(&self) -> CampaignState {
        *self.state.read().await
    }

    pub async fn elapsed_secs(&self) -> u64 {
        let started = *self.started_at.lock().await;
        match started {
            Some(instant) => {
                let dur = instant.elapsed();
                dur.as_secs()
            }
            None => 0,
        }
    }

    pub async fn duration_limit_secs(&self) -> u64 {
        *self.duration_limit_secs.lock().await
    }

    pub async fn active_worker_count(&self) -> usize {
        self.workers.lock().await.len()
    }

    pub async fn handle_command(&self, cmd: ControlCommand) -> Result<(), RunnerError> {
        match cmd {
            ControlCommand::Start {
                duration_secs,
                workers,
            } => {
                check_bwrap_available()?;

                let effective = if workers == 0 {
                    self.config.default_workers
                } else {
                    workers
                };

                let targets = self.manifest.targets.clone();
                let mut slots: Vec<(String, LaneSpec)> = Vec::new();
                for target in &targets {
                    for lane in target.effective_lanes() {
                        slots.push((target.id.clone(), lane));
                    }
                }

                {
                    let mut guard = self.state.write().await;
                    *guard = CampaignState::Running;
                }
                let _ = self
                    .event_tx
                    .send(RunnerOutputEvent::CampaignStateChanged(CampaignState::Running))
                    .await;

                {
                    let mut started = self.started_at.lock().await;
                    *started = Some(std::time::Instant::now());
                }
                {
                    let mut limit = self.duration_limit_secs.lock().await;
                    *limit = duration_secs;
                }
                {
                    let mut concurrency = self.target_concurrency.lock().await;
                    *concurrency = effective;
                }

                if duration_secs > 0 {
                    let pool = self.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(duration_secs)).await;
                        let _ = pool.stop_all().await;
                    });
                }

                for i in 0..effective {
                    if slots.is_empty() {
                        break;
                    }
                    let (target_id, lane) = slots[i % slots.len()].clone();
                    let lane_id = lane.id.clone();
                    let worker_id = make_worker_id(&target_id, &lane_id, i, slots.len());
                    self.spawn_worker(target_id, lane, worker_id).await?;
                }
            }
            ControlCommand::PauseAll => {
                let worker_ids: Vec<String> = {
                    let guard = self.workers.lock().await;
                    guard.keys().cloned().collect()
                };
                for worker_id in worker_ids {
                    self.pause_worker(&worker_id).await;
                }
                {
                    let mut guard = self.state.write().await;
                    *guard = CampaignState::Paused;
                }
                let _ = self
                    .event_tx
                    .send(RunnerOutputEvent::CampaignStateChanged(CampaignState::Paused))
                    .await;
            }
            ControlCommand::ResumeAll => {
                let worker_ids: Vec<String> = {
                    let guard = self.workers.lock().await;
                    guard.keys().cloned().collect()
                };
                for worker_id in worker_ids {
                    self.resume_worker(&worker_id).await;
                }
                {
                    let mut guard = self.state.write().await;
                    *guard = CampaignState::Running;
                }
                let _ = self
                    .event_tx
                    .send(RunnerOutputEvent::CampaignStateChanged(CampaignState::Running))
                    .await;
            }
            ControlCommand::PauseWorker { worker_id } => {
                self.pause_worker(&worker_id).await;
            }
            ControlCommand::ResumeWorker { worker_id } => {
                self.resume_worker(&worker_id).await;
            }
            ControlCommand::KillWorker { worker_id } => {
                self.kill_worker(&worker_id).await;
            }
            ControlCommand::ScaleWorkers { workers } => {
                let target = workers.max(1);
                let current = self.active_worker_count().await;
                if target > current {
                    let targets = self.manifest.targets.clone();
                    let mut slots: Vec<(String, LaneSpec)> = Vec::new();
                    for target in &targets {
                        for lane in target.effective_lanes() {
                            slots.push((target.id.clone(), lane));
                        }
                    }
                    for i in current..target {
                        if slots.is_empty() {
                            break;
                        }
                        let (target_id, lane) = slots[i % slots.len()].clone();
                        let lane_id = lane.id.clone();
                        let worker_id = make_worker_id(&target_id, &lane_id, i, slots.len());
                        self.spawn_worker(target_id, lane, worker_id).await?;
                    }
                } else if target < current {
                    let worker_ids: Vec<String> = {
                        let guard = self.workers.lock().await;
                        guard.keys().cloned().collect()
                    };
                    let excess = current - target;
                    for worker_id in worker_ids.into_iter().take(excess) {
                        self.kill_worker(&worker_id).await;
                    }
                }
                {
                    let mut concurrency = self.target_concurrency.lock().await;
                    *concurrency = target;
                }
            }
            ControlCommand::StopAll => {
                self.stop_all().await?;
            }
        }
        Ok(())
    }

    pub async fn reallocate_targets(
        &self,
        allocations: HashMap<String, usize>,
    ) -> Result<usize, RunnerError> {
        if !matches!(self.current_state().await, CampaignState::Running) {
            return Ok(0);
        }
        let mut current_counts: HashMap<String, usize> = HashMap::new();
        {
            let guard = self.workers.lock().await;
            for w in guard.values() {
                *current_counts.entry(w.target_id.clone()).or_default() += 1;
            }
        }
        let max_total = (*self.target_concurrency.lock().await)
            .max(self.config.default_workers)
            .max(1);
        let plan = compute_reallocation_plan(&current_counts, &allocations, max_total);
        let mut changes: usize = 0;

        for (tid, delta) in &plan {
            if *delta >= 0 {
                continue;
            }
            let want = (-*delta) as usize;
            let victims: Vec<String> = {
                let guard = self.workers.lock().await;
                guard
                    .iter()
                    .filter(|(_, w)| w.target_id == *tid)
                    .map(|(id, _)| id.clone())
                    .take(want)
                    .collect()
            };
            for wid in victims {
                self.kill_worker(&wid).await;
                changes += 1;
            }
        }

        for (tid, delta) in &plan {
            if *delta <= 0 {
                continue;
            }
            let Some(target) = self.manifest.targets.iter().find(|t| t.id == *tid) else {
                continue;
            };
            let lanes = target.effective_lanes();
            if lanes.is_empty() {
                continue;
            }
            for i in 0..(*delta as usize) {
                let lane = &lanes[i % lanes.len()];
                let worker_id = unique_worker_id(tid, &lane.id);
                self.spawn_worker(tid.clone(), lane.clone(), worker_id).await?;
                changes += 1;
            }
        }
        Ok(changes)
    }

    pub async fn stop_all(&self) -> Result<(), RunnerError> {
        let active: Vec<ActiveWorker> = {
            let mut guard = self.workers.lock().await;
            guard.drain().map(|(_, w)| w).collect()
        };

        for worker in &active {
            if let Some(pid) = worker.pid {
                let _ = send_signal(pid, "-TERM").await;
            }
        }

        {
            let mut guard = self.state.write().await;
            *guard = CampaignState::Stopping;
        }

        tokio::time::sleep(std::time::Duration::from_millis(2000)).await;

        for worker in &active {
            if let Some(pid) = worker.pid {
                let _ = send_signal(pid, "-KILL").await;
            }
        }

        {
            let mut started = self.started_at.lock().await;
            *started = None;
        }
        {
            let mut limit = self.duration_limit_secs.lock().await;
            *limit = 0;
        }
        {
            let mut concurrency = self.target_concurrency.lock().await;
            *concurrency = 0;
        }
        {
            let mut guard = self.state.write().await;
            *guard = CampaignState::Completed;
        }
        let _ = self
            .event_tx
            .send(RunnerOutputEvent::CampaignStateChanged(CampaignState::Completed))
            .await;

        Ok(())
    }

    async fn spawn_worker(
        &self,
        target_id: String,
        lane: LaneSpec,
        worker_id: String,
    ) -> Result<(), RunnerError> {
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();

        let manifest = self.manifest.clone();
        let host_id = self.config.host_id.clone();
        let limits = self.config.limits.clone();
        let work_root = self.config.work_root.clone();
        let event_tx = self.event_tx.clone();
        let wid = worker_id.clone();
        let tid = target_id.clone();
        let lane_clone = lane.clone();
        let duration_secs = *self.duration_limit_secs.lock().await;
        let workers = self.workers.clone();

        let task = tokio::spawn(async move {
            let ctx = WorkerRunCtx {
                workers,
                worker_id: wid.clone(),
            };
            run_worker_loop(
                manifest,
                host_id,
                limits,
                work_root,
                tid,
                lane_clone,
                wid,
                cancel_rx,
                event_tx,
                duration_secs,
                ctx,
            )
            .await;
        });

        self.workers.lock().await.insert(
            worker_id.clone(),
            ActiveWorker {
                worker_id: worker_id.clone(),
                target_id: target_id.clone(),
                lane_id: lane.id.clone(),
                pid: None,
                state: WorkerState::Starting,
                cancel_tx,
                task_handle: task,
            },
        );

        Ok(())
    }

    async fn pause_worker(&self, worker_id: &str) {
        let mut guard = self.workers.lock().await;
        if let Some(worker) = guard.get(worker_id) {
            if let Some(pid) = worker.pid {
                let _ = send_signal(pid, "-STOP").await;
            }
        }
        if let Some(worker) = guard.get_mut(worker_id) {
            worker.state = WorkerState::Paused;
        }
    }

    async fn resume_worker(&self, worker_id: &str) {
        let mut guard = self.workers.lock().await;
        if let Some(worker) = guard.get(worker_id) {
            if let Some(pid) = worker.pid {
                let _ = send_signal(pid, "-CONT").await;
            }
        }
        if let Some(worker) = guard.get_mut(worker_id) {
            worker.state = WorkerState::Running;
        }
    }

    async fn kill_worker(&self, worker_id: &str) {
        if let Some(worker) = self.workers.lock().await.remove(worker_id) {
            if let Some(pid) = worker.pid {
                let _ = send_signal(pid, "-KILL").await;
            }
            worker.task_handle.abort();
            let _ = worker.cancel_tx.send(());
        }
    }
}

fn make_worker_id(target_id: &str, lane_id: &str, slot_idx: usize, slot_count: usize) -> String {
    if slot_idx < slot_count {
        format!("{target_id}-{lane_id}")
    } else {
        let replica = (slot_idx / slot_count) + 1;
        format!("{target_id}-{lane_id}-w{replica}")
    }
}

async fn send_signal(pid: u32, signal: &str) -> std::io::Result<()> {
    let _ = Command::new("kill")
        .arg(signal)
        .arg(pid.to_string())
        .output()
        .await;
    Ok(())
}

struct WorkerRunCtx {
    workers: Arc<Mutex<HashMap<String, ActiveWorker>>>,
    worker_id: String,
}

#[allow(clippy::too_many_arguments)]
async fn run_worker_loop(
    manifest: Arc<ArenaManifest>,
    host_id: String,
    limits: SandboxLimits,
    work_root: PathBuf,
    target_id: String,
    lane: LaneSpec,
    worker_id: String,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
    event_tx: mpsc::Sender<RunnerOutputEvent>,
    duration_secs: u64,
    ctx: WorkerRunCtx,
) {
    let safe_worker_id = sanitize_id(&worker_id);
    let scratch_dir = work_root.join("workers").join(&safe_worker_id);
    let _ = tokio::fs::create_dir_all(&scratch_dir).await;
    let crash_dir = scratch_dir.join("crashes");
    let _ = tokio::fs::create_dir_all(&crash_dir).await;

    let engine = lane.engine;
    let language = manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
        .map(|t| t.language)
        .unwrap_or(arena_core::manifest::Language::Rust);

    let adapter: Arc<dyn FuzzEngineAdapter> = Arc::from(adapter_for(language, engine));

    let mut telemetry = WorkerTelemetry {
        worker_id: worker_id.clone(),
        host_id: host_id.clone(),
        target_id: target_id.clone(),
        lane_id: lane.id.clone(),
        engine,
        language,
        state: WorkerState::Starting,
        execs_per_sec: 0.0,
        total_execs: 0,
        cov_edges: 0,
        features: 0,
        corpus_count: 0,
        corpus_bytes: 0,
        rss_mb: 0.0,
        cpu_pct: 0.0,
        stability_pct: 100.0,
        oom_count: 0,
        timeout_count: 0,
        leak_count: 0,
    };

    let target = manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
        .cloned();

    let Some(target_spec) = target else {
        telemetry.state = WorkerState::Error;
        let _ = event_tx.send(RunnerOutputEvent::Telemetry(telemetry)).await;
        return;
    };

    let corpus_dir = if target_spec.corpus_dir.is_empty() {
        scratch_dir.join("corpus")
    } else {
        target_spec.corpus_dir.clone()
    };
    let _ = tokio::fs::create_dir_all(&corpus_dir).await;

    let mut bwrap_config = BwrapConfig {
        source_root_ro: manifest.source_root.clone(),
        work_dir_rw: scratch_dir.clone(),
        corpus_dir_rw: corpus_dir.clone(),
        crash_dir_rw: crash_dir.clone(),
        limits: limits.clone(),
        extra_ro_binds: vec![],
        extra_env: vec![],
    };

    let inv = match adapter.build_command(&target_spec, &lane, &bwrap_config, duration_secs) {
        Ok(inv) => inv,
        Err(_) => {
            telemetry.state = WorkerState::Error;
            let _ = event_tx.send(RunnerOutputEvent::Telemetry(telemetry)).await;
            return;
        }
    };
    let afl_stats_path = inv.afl_stats_path.clone();
    let afl_crashes_dir = scratch_dir.join("afl-out").join("default").join("crashes");
    bwrap_config.extra_ro_binds.extend(inv.extra_ro_binds);
    bwrap_config.extra_env.extend(inv.extra_env);
    let argv = match build_bwrap_argv(&bwrap_config, &inv.inner_argv) {
        Ok(argv) => argv,
        Err(_) => {
            telemetry.state = WorkerState::Error;
            let _ = event_tx
                .send(RunnerOutputEvent::Telemetry(telemetry))
                .await;
            return;
        }
    };

    let bwrap_bin = match check_bwrap_available() {
        Ok(p) => p,
        Err(_) => {
            telemetry.state = WorkerState::Error;
            let _ = event_tx.send(RunnerOutputEvent::Telemetry(telemetry)).await;
            return;
        }
    };

    let mut child = match Command::new(&bwrap_bin)
        .args(&argv)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            telemetry.state = WorkerState::Error;
            let _ = event_tx
                .send(RunnerOutputEvent::Telemetry(telemetry))
                .await;
            return;
        }
    };

    let pid = child.id();
    telemetry.state = WorkerState::Running;
    let _ = event_tx
        .send(RunnerOutputEvent::Telemetry(telemetry.clone()))
        .await;

    {
        if let Some(w) = ctx.workers.lock().await.get_mut(&ctx.worker_id) {
            w.pid = pid;
            w.state = WorkerState::Running;
        }
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let telemetry = Arc::new(Mutex::new(telemetry));
    let log_tail = Arc::new(Mutex::new(Vec::<String>::new()));
    let crash_artifact = Arc::new(Mutex::new(None::<(Option<PathBuf>, String)>));

    let telemetry_task = tokio::spawn({
        let afl_stats_path = afl_stats_path.clone();
        let afl_crashes_dir = afl_crashes_dir.clone();
        let target_id = target_id.clone();
        let lane_id = lane.id.clone();
        let mut last_afl_crashes: u64 = 0;
        let telemetry = telemetry.clone();
        let event_tx = event_tx.clone();
        let workers = ctx.workers.clone();
        let worker_id = ctx.worker_id.clone();
        async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
                let mut rss_monitor = crate::rss_leak::RollingRssLeakMonitor::default();
                let mut leak_active = false;
                let poll_start = std::time::Instant::now();
            interval.tick().await;
            loop {
                interval.tick().await;
                if let Some(p) = pid {
                    let (rss, cpu) = sample_proc_stats(p);
                    {
                        let mut telem = telemetry.lock().await;
                        telem.rss_mb = rss;
                        telem.cpu_pct = cpu;
                        if rss > 0.0 {
                        let sample = crate::rss_leak::RssSample {
                        timestamp_sec: poll_start.elapsed().as_secs_f64(),
                        rss_mb: rss,
                        execs: telem.total_execs,
                        };
                        let report = rss_monitor.record(sample);
                        if report.leaking && !leak_active {
                        telem.leak_count = telem.leak_count.saturating_add(1);
                        leak_active = true;
                        } else if !report.leaking {
                        leak_active = false;
                        }
                        }
                    }
                }
                {
                    if let Some(w) = workers.lock().await.get_mut(&worker_id) {
                        w.state = WorkerState::Running;
                    }
                }
                if let Some(ref stats_p) = afl_stats_path {
                    let new_crashes = {
                        let mut telem = telemetry.lock().await;
                        crate::engines::aflpp::poll_fuzzer_stats_file(stats_p, &mut telem)
                    };
                    if let Some(crashes) = new_crashes.filter(|c| *c > last_afl_crashes) {
                        last_afl_crashes = crashes;
                        let _ = event_tx
                            .send(RunnerOutputEvent::CrashArtifact {
                                worker_id: worker_id.clone(),
                                target_id: target_id.clone(),
                                lane_id: lane_id.clone(),
                                artifact_path: newest_afl_crash(&afl_crashes_dir),
                                log_tail: format!("AFL++ saved_crashes={crashes}"),
                            })
                            .await;
                    }
                }
                let snap = telemetry.lock().await.clone();
                if event_tx.send(RunnerOutputEvent::Telemetry(snap)).await.is_err() {
                    break;
                }
            }
        }
    });

    let read_stdout = {
        let event_tx = event_tx.clone();
        let worker_id = worker_id.clone();
        let host_id = host_id.clone();
        let telemetry = telemetry.clone();
        let log_tail = log_tail.clone();
        let crash_artifact = crash_artifact.clone();
        let adapter = adapter.clone();
        async move {
            if let Some(stdout) = stdout {
                let reader = BufReader::new(stdout);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let ts_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    let _ = event_tx
                        .send(RunnerOutputEvent::Log(LogLine {
                            ts_ms,
                            host_id: host_id.clone(),
                            worker_id: worker_id.clone(),
                            stream: "stdout".to_string(),
                            text: line.clone(),
                        }))
                        .await;

                    {
                        let mut tail = log_tail.lock().await;
                        tail.push(line.clone());
                        if tail.len() > LOG_TAIL_LINES {
                            let excess = tail.len() - LOG_TAIL_LINES;
                            tail.drain(..excess);
                        }
                    }

                    let ev = {
                        let mut telem = telemetry.lock().await;
                        adapter.parse_log_line(&line, &mut telem)
                    };

                    if let Some(ev) = ev {
                        match ev {
                            EngineEvent::MetricsUpdated
                            | EngineEvent::Oom
                            | EngineEvent::Timeout
                            | EngineEvent::Leak => {
                                let snap = telemetry.lock().await.clone();
                                let _ = event_tx
                                    .send(RunnerOutputEvent::Telemetry(snap))
                                    .await;
                            }
                            EngineEvent::Crash {
                                artifact_path,
                                summary,
                            } => {
                                *crash_artifact.lock().await = Some((artifact_path, summary));
                                let snap = telemetry.lock().await.clone();
                                let _ = event_tx
                                    .send(RunnerOutputEvent::Telemetry(snap))
                                    .await;
                            }
                        }
                    }
                }
            }
        }
    };

    let read_stderr = {
        let event_tx = event_tx.clone();
        let worker_id = worker_id.clone();
        let host_id = host_id.clone();
        let telemetry = telemetry.clone();
        let log_tail = log_tail.clone();
        let crash_artifact = crash_artifact.clone();
        let adapter = adapter.clone();
        async move {
            if let Some(stderr) = stderr {
                let reader = BufReader::new(stderr);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let ts_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    let _ = event_tx
                        .send(RunnerOutputEvent::Log(LogLine {
                            ts_ms,
                            host_id: host_id.clone(),
                            worker_id: worker_id.clone(),
                            stream: "stderr".to_string(),
                            text: line.clone(),
                        }))
                        .await;

                    {
                        let mut tail = log_tail.lock().await;
                        tail.push(line.clone());
                        if tail.len() > LOG_TAIL_LINES {
                            let excess = tail.len() - LOG_TAIL_LINES;
                            tail.drain(..excess);
                        }
                    }

                    let ev = {
                        let mut telem = telemetry.lock().await;
                        adapter.parse_log_line(&line, &mut telem)
                    };

                    if let Some(ev) = ev {
                        match ev {
                            EngineEvent::MetricsUpdated
                            | EngineEvent::Oom
                            | EngineEvent::Timeout
                            | EngineEvent::Leak => {
                                let snap = telemetry.lock().await.clone();
                                let _ = event_tx
                                    .send(RunnerOutputEvent::Telemetry(snap))
                                    .await;
                            }
                            EngineEvent::Crash {
                                artifact_path,
                                summary,
                            } => {
                                *crash_artifact.lock().await = Some((artifact_path, summary));
                                let snap = telemetry.lock().await.clone();
                                let _ = event_tx
                                    .send(RunnerOutputEvent::Telemetry(snap))
                                    .await;
                            }
                        }
                    }
                }
            }
        }
    };

    let stdout_task = tokio::spawn(read_stdout);
    let stderr_task = tokio::spawn(read_stderr);

    let (status, was_cancelled) = tokio::select! {
        s = child.wait() => (s, false),
        _ = &mut cancel_rx => {
            let _ = child.kill().await;
            (child.wait().await, true)
        }
    };

    let _ = stdout_task.await;
    let _ = stderr_task.await;
    telemetry_task.abort();

    let crash_artifact = crash_artifact.lock().await.clone();
    let log_tail = log_tail.lock().await.clone();

    let (artifact_path, tail) = match crash_artifact {
        Some((ref path, _)) => {
            let tail = log_tail
                .iter()
                .rev()
                .take(LOG_TAIL_LINES)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            (remap_artifact_path(path.clone(), &crash_dir, &scratch_dir), tail)
        }
        None => {
            let tail = log_tail
                .iter()
                .rev()
                .take(LOG_TAIL_LINES)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            (remap_artifact_path(None, &crash_dir, &scratch_dir), tail)
        }
    };

    let had_crash_event = crash_artifact.is_some();

    let crashed = if was_cancelled {
        had_crash_event || artifact_path.is_some()
    } else {
        match status {
            Ok(s) => !s.success(),
            Err(_) => true,
        }
    };

    if crashed {
        let mut telem = telemetry.lock().await;
        telem.state = WorkerState::Crashed;
        let snap = telem.clone();
        let _ = event_tx
            .send(RunnerOutputEvent::Telemetry(snap))
            .await;
        let _ = event_tx
            .send(RunnerOutputEvent::CrashArtifact {
                worker_id: worker_id.clone(),
                target_id: target_id.clone(),
                lane_id: lane.id.clone(),
                artifact_path,
                log_tail: tail,
            })
            .await;
    } else if was_cancelled {
        let mut telem = telemetry.lock().await;
        telem.state = WorkerState::Stopped;
        let snap = telem.clone();
        let _ = event_tx
            .send(RunnerOutputEvent::Telemetry(snap))
            .await;
    }
}

fn remap_artifact_path(
    path: Option<PathBuf>,
    crash_dir: &Path,
    scratch_dir: &Path,
) -> Option<PathBuf> {
    if let Some(p) = path {
        let path_str = p.to_string_lossy();
        let host_path = if let Some(rel) = path_str.strip_prefix("/crashes/") {
            crash_dir.join(rel)
        } else if let Some(rel) = path_str.strip_prefix("/work/") {
            scratch_dir.join(rel)
        } else {
            p.clone()
        };
        if host_path.exists() {
            return Some(host_path);
        }
    }
    scan_crash_dir(crash_dir)
}

fn scan_crash_dir(crash_dir: &Path) -> Option<PathBuf> {
    let entries = match std::fs::read_dir(crash_dir) {
        Ok(e) => e,
        Err(_) => return None,
    };

    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let mtime = match entry.metadata() {
            Ok(m) => m.modified().ok(),
            Err(_) => None,
        };
        if let Some(mtime) = mtime {
            if best.as_ref().is_none_or(|b| mtime > b.0) {
                best = Some((mtime, path));
            }
        }
    }

    best.map(|(_, p)| p)
}

fn sanitize_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
#[test]
fn test_compute_reallocation_plan_respects_floor_and_cap() {
    let mut current: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    current.insert("a".to_string(), 2);
    current.insert("b".to_string(), 2);
    let mut desired: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    desired.insert("a".to_string(), 0);
    desired.insert("b".to_string(), 10);
    // Floor: a is raised to 1; cap: b is trimmed so total stays at 4.
    let plan = compute_reallocation_plan(&current, &desired, 4);
    assert_eq!(plan["a"], -1);
    assert_eq!(plan["b"], 1);
    assert_eq!(plan.values().sum::<isize>(), 0);
    // Cap below floor count disables the floor.
    let empty: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let p2 = compute_reallocation_plan(&empty, &desired, 1);
    assert_eq!(p2["a"], 0);
    assert_eq!(p2["b"], 1);
}
    use super::{compute_reallocation_plan, make_worker_id};

    #[test]
    fn test_make_worker_id_unique_across_replicas() {
        // 6 workers across 2 slots: 3 workers per slot, producing 6 distinct IDs.
        let mut ids: Vec<String> = Vec::new();
        for slot_idx in 0..6 {
            let target_id = if slot_idx % 2 == 0 { "t1" } else { "t2" };
            ids.push(make_worker_id(target_id, "l1", slot_idx, 2));
        }

        let expected = vec![
            "t1-l1".to_string(),
            "t2-l1".to_string(),
            "t1-l1-w2".to_string(),
            "t2-l1-w2".to_string(),
            "t1-l1-w3".to_string(),
            "t2-l1-w3".to_string(),
        ];
        assert_eq!(ids, expected);

        let distinct: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(distinct.len(), 6);
    }
}
