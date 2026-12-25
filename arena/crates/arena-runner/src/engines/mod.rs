#![forbid(unsafe_code)]

pub mod aflpp;
pub mod atheris;
pub mod go_fuzz;
pub mod js_ts_fuzz;
pub mod kotlin_fuzz;
pub mod libfuzzer;
pub mod rust_fuzz;
pub mod swift_fuzz;

use std::path::PathBuf;

use arena_core::manifest::{EngineKind, Language, LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;

use crate::sandbox::{BwrapConfig, RunnerError};

/// A fully-resolved invocation for a fuzzing engine, including the argv,
/// extra environment variables, read-only bind mounts, and an optional
/// path to the AFL++ `fuzzer_stats` file for 5 Hz polling.
#[derive(Debug, Clone)]
pub struct EngineInvocation {
    /// The full argv to execute (program + arguments).
    pub inner_argv: Vec<String>,
    /// Extra environment variables to set in the sandbox.
    pub extra_env: Vec<(String, String)>,
    /// Extra read-only bind mounts (source, destination).
    pub extra_ro_binds: Vec<(PathBuf, PathBuf)>,
    /// Path to the AFL++ `fuzzer_stats` file, set by the AFL++ adapter
    /// so the runner can poll it at 5 Hz.
    pub afl_stats_path: Option<PathBuf>,
}

/// Events that can be extracted from a single line of engine output.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineEvent {
    /// The engine reported updated metrics (execs/sec, coverage, etc.).
    MetricsUpdated,
    /// A crash was found.
    Crash {
        /// Path to the crash artifact, if available.
        artifact_path: Option<PathBuf>,
        /// A human-readable summary of the crash.
        summary: String,
    },
    /// The engine or target was killed by the OOM killer.
    Oom,
    /// The engine or target timed out.
    Timeout,
    /// A memory leak was detected.
    Leak,
}

/// A trait implemented by each fuzzing engine adapter.
///
/// Adapters know how to build the correct command line for their engine,
/// and how to parse engine-specific log lines into structured events.
pub trait FuzzEngineAdapter: Send + Sync {
    /// The engine kind this adapter implements.
    fn engine_kind(&self) -> EngineKind;

    /// Builds the full invocation for the given target, lane, and sandbox
    /// configuration.
    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, RunnerError>;

    /// Parses a single line of engine output, updating the telemetry state
    /// in place and returning an event if the line is significant.
    fn parse_log_line(
        &self,
        line: &str,
        state: &mut WorkerTelemetry,
    ) -> Option<EngineEvent>;
}

/// Returns a boxed adapter for the given language and engine kind.
///
/// The `engine` parameter is used first; if it does not map to a known
/// adapter, the `lang` parameter is used as a fallback to select the
/// default engine for that language.
pub fn adapter_for(
    _lang: Language,
    engine: EngineKind,
) -> Box<dyn FuzzEngineAdapter> {
    match engine {
        EngineKind::LibFuzzer => Box::new(libfuzzer::LibFuzzerAdapter),
        EngineKind::AflPp => Box::new(aflpp::AflPpAdapter),
        EngineKind::Atheris => Box::new(atheris::AtherisAdapter),
        EngineKind::GoFuzz => Box::new(go_fuzz::GoFuzzAdapter),
        EngineKind::CargoFuzz => Box::new(rust_fuzz::RustFuzzAdapter),
        EngineKind::JazzerJs => Box::new(js_ts_fuzz::JsTsFuzzAdapter),
        EngineKind::KotlinJazzer => Box::new(kotlin_fuzz::KotlinFuzzAdapter),
        EngineKind::SwiftLibFuzzer => Box::new(swift_fuzz::SwiftFuzzAdapter),
    }
}
