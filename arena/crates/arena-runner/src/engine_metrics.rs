#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EngineStreamKind {
    LibFuzzer,
    Aflpp,
    CargoFuzz,
    Atheris,
    GoFuzz,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NormalizedEngineTick {
    pub engine: String,
    pub execs_per_sec: f64,
    pub total_execs: u64,
    pub cov_edges: u64,
    pub corpus_count: u64,
    pub rss_mb: f64,
    pub stability_pct: f64,
    pub oom_count: u64,
    pub timeout_count: u64,
}

fn parse_u64(s: &str) -> Option<u64> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',' && *c != '_')
        .collect();
    let token = clean
        .split(|c: char| !c.is_ascii_digit())
        .find(|part| !part.is_empty())?;
    token.parse::<u64>().ok()
}

fn parse_f64(s: &str) -> Option<f64> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',' && *c != '_')
        .collect();
    for part in clean.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+')) {
        if let Ok(v) = part.parse::<f64>() {
            if v.is_finite() {
                return Some(v);
            }
        }
    }
    None
}

fn clamp_common(tick: &mut NormalizedEngineTick) {
    if !tick.execs_per_sec.is_finite() || tick.execs_per_sec < 0.0 {
        tick.execs_per_sec = 0.0;
    }
    if !tick.rss_mb.is_finite() || tick.rss_mb < 0.0 {
        tick.rss_mb = 0.0;
    }
    if !tick.stability_pct.is_finite() {
        tick.stability_pct = 100.0;
    }
    tick.stability_pct = tick.stability_pct.clamp(0.0, 100.0);
}

fn engine_label(kind: EngineStreamKind) -> &'static str {
    match kind {
        EngineStreamKind::LibFuzzer => "libfuzzer",
        EngineStreamKind::Aflpp => "aflpp",
        EngineStreamKind::CargoFuzz => "cargo_fuzz",
        EngineStreamKind::Atheris => "atheris",
        EngineStreamKind::GoFuzz => "go_fuzz",
    }
}

fn parse_libfuzzer_style(raw: &str, mut tick: NormalizedEngineTick) -> NormalizedEngineTick {
    tick.stability_pct = 100.0;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // e.g. "#1024   pulse  cov: 512 ft: 1024 corp: 12/12b exec/s: 1000 rss: 10Mb"
        if let Some(rest) = trimmed.strip_prefix('#') {
            if let Some(execs) = parse_u64(rest) {
                tick.total_execs = execs;
            }
        }
        if let Some(idx) = trimmed.find("cov:") {
            if let Some(v) = parse_u64(&trimmed[idx + 4..]) {
                tick.cov_edges = v;
            }
        }
        if let Some(idx) = trimmed.find("corp:") {
            if let Some(v) = parse_u64(&trimmed[idx + 5..]) {
                tick.corpus_count = v;
            }
        }
        if let Some(idx) = trimmed.find("exec/s:") {
            if let Some(v) = parse_f64(&trimmed[idx + 7..]) {
                tick.execs_per_sec = v;
            }
        }
        if let Some(idx) = trimmed.find("rss:") {
            if let Some(v) = parse_f64(&trimmed[idx + 4..]) {
                tick.rss_mb = v;
            }
        }
        if trimmed.contains("out-of-memory") || trimmed.contains("OOM") {
            tick.oom_count = tick.oom_count.saturating_add(1);
        }
        if trimmed.contains("timeout") {
            tick.timeout_count = tick.timeout_count.saturating_add(1);
        }
    }
    tick
}

fn parse_aflpp(raw: &str, mut tick: NormalizedEngineTick) -> NormalizedEngineTick {
    tick.stability_pct = 100.0;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(sep) = trimmed.find(':') else {
            continue;
        };
        let key = trimmed[..sep].trim();
        let value = trimmed[sep + 1..].trim();
        match key {
            "execs_done" => {
                if let Some(v) = parse_u64(value) {
                    tick.total_execs = v;
                }
            }
            "execs_per_sec" => {
                if let Some(v) = parse_f64(value) {
                    tick.execs_per_sec = v;
                }
            }
            "corpus_count" => {
                if let Some(v) = parse_u64(value) {
                    tick.corpus_count = v;
                }
            }
            "edges_found" => {
                if let Some(v) = parse_u64(value) {
                    tick.cov_edges = v;
                }
            }
            "stability" => {
                let stripped = value.trim_end_matches('%').trim();
                if let Some(v) = parse_f64(stripped) {
                    tick.stability_pct = v.clamp(0.0, 100.0);
                }
            }
            "saved_hangs" => {
                if let Some(v) = parse_u64(value) {
                    tick.timeout_count = v;
                }
            }
            _ => {}
        }
    }
    tick
}

fn parse_gofuzz(raw: &str, mut tick: NormalizedEngineTick) -> NormalizedEngineTick {
    tick.stability_pct = 100.0;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(idx) = trimmed.find("execs:") {
            let rest = &trimmed[idx + 6..];
            if let Some(v) = parse_u64(rest) {
                tick.total_execs = v;
            }
        }
        // "(1234/sec)"
        if let Some(open) = trimmed.find('(') {
            let after = &trimmed[open + 1..];
            if let Some(slash) = after.find("/sec") {
                if let Some(v) = parse_f64(&after[..slash]) {
                    tick.execs_per_sec = v;
                }
            }
        }
        if let Some(idx) = trimmed.find("new interesting:") {
            if let Some(v) = parse_u64(&trimmed[idx + 16..]) {
                tick.corpus_count = v;
            }
        }
        if let Some(idx) = trimmed.find("total:") {
            if let Some(v) = parse_u64(&trimmed[idx + 6..]) {
                tick.cov_edges = v;
            }
        }
    }
    tick
}

pub fn parse_engine_tick(kind: EngineStreamKind, raw: &str) -> NormalizedEngineTick {
    let mut tick = NormalizedEngineTick {
        engine: engine_label(kind).to_string(),
        ..NormalizedEngineTick::default()
    };

    match kind {
        EngineStreamKind::LibFuzzer
        | EngineStreamKind::CargoFuzz
        | EngineStreamKind::Atheris => tick = parse_libfuzzer_style(raw, tick),
        EngineStreamKind::Aflpp => tick = parse_aflpp(raw, tick),
        EngineStreamKind::GoFuzz => tick = parse_gofuzz(raw, tick),
    }

    clamp_common(&mut tick);
    tick
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libfuzzer_pulse_new_line() {
        let raw = "#4096\tNEW\tcov: 128 ft: 256 corp: 12/12b exec/s: 2048 rss: 42Mb\n";
        let t = parse_engine_tick(EngineStreamKind::LibFuzzer, raw);
        assert_eq!(t.engine, "libfuzzer");
        assert_eq!(t.total_execs, 4096);
        assert_eq!(t.cov_edges, 128);
        assert_eq!(t.corpus_count, 12);
        assert_eq!(t.execs_per_sec, 2048.0);
        assert_eq!(t.rss_mb, 42.0);
        assert_eq!(t.stability_pct, 100.0);
        assert_eq!(t.oom_count, 0);
        assert_eq!(t.timeout_count, 0);
    }

    #[test]
    fn aflpp_fuzzer_stats_block() {
        let raw = "\
start_time        : 1700000000
execs_done        : 12345
execs_per_sec     : 987.5
corpus_count      : 77
edges_found       : 512
stability         : 99.5%
saved_hangs       : 3
";
        let t = parse_engine_tick(EngineStreamKind::Aflpp, raw);
        assert_eq!(t.engine, "aflpp");
        assert_eq!(t.total_execs, 12345);
        assert_eq!(t.execs_per_sec, 987.5);
        assert_eq!(t.corpus_count, 77);
        assert_eq!(t.cov_edges, 512);
        assert_eq!(t.stability_pct, 99.5);
        assert_eq!(t.timeout_count, 3);
    }

    #[test]
    fn gofuzz_elapsed_line() {
        let raw = "fuzz: elapsed: 3s, execs: 10000 (3333/sec), new interesting: 5 (total: 250)\n";
        let t = parse_engine_tick(EngineStreamKind::GoFuzz, raw);
        assert_eq!(t.engine, "go_fuzz");
        assert_eq!(t.total_execs, 10000);
        assert_eq!(t.execs_per_sec, 3333.0);
        assert_eq!(t.corpus_count, 5);
        assert_eq!(t.cov_edges, 250);
        assert_eq!(t.stability_pct, 100.0);
    }

    #[test]
    fn atheris_oom_and_timeout_markers() {
        let raw = "\
ERROR: libFuzzer: out-of-memory (used: 2048Mb; limit: 2048Mb)
ERROR: libFuzzer: timeout after 25 seconds
ERROR: libFuzzer: out-of-memory
";
        let t = parse_engine_tick(EngineStreamKind::Atheris, raw);
        assert_eq!(t.engine, "atheris");
        assert_eq!(t.oom_count, 2);
        assert_eq!(t.timeout_count, 1);
        assert_eq!(t.stability_pct, 100.0);
    }

    #[test]
    fn empty_and_garbage_utf8_input_is_safe() {
        let garbage = "🦀🗑️ \u{fffd} not a tick :::: %%% ### ∞ NaN -5";
        for kind in [
            EngineStreamKind::LibFuzzer,
            EngineStreamKind::Aflpp,
            EngineStreamKind::CargoFuzz,
            EngineStreamKind::Atheris,
            EngineStreamKind::GoFuzz,
        ] {
            let t = parse_engine_tick(kind, "");
            assert!(t.execs_per_sec.is_finite() && t.execs_per_sec >= 0.0);
            assert!(t.rss_mb.is_finite() && t.rss_mb >= 0.0);
            assert!((0.0..=100.0).contains(&t.stability_pct));

            let g = parse_engine_tick(kind, garbage);
            assert!(g.execs_per_sec.is_finite() && g.execs_per_sec >= 0.0);
            assert!(g.rss_mb.is_finite() && g.rss_mb >= 0.0);
            assert!((0.0..=100.0).contains(&g.stability_pct));
        }
    }
}