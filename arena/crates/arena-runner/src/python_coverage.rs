#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use arena_core::manifest::TargetSpec;

use crate::coverage::{FileCoverageOverlay, LineHeat};
use crate::engines::atheris::discover_venv_python;
use crate::sandbox::{build_bwrap_argv, check_bwrap_available, BwrapConfig, SandboxLimits};

const HARNESS_MARKER: &str = "/work/fuzz_harness.py";
const COLLECT_COV_SCRIPT: &str = r###"import ast
import json
import os
import runpy
import sys
import time

TIMEOUT = 8.0
DEADLINE = time.monotonic() + TIMEOUT
HARNESS = "/work/fuzz_harness.py"
HARNESS_REL = os.environ.get("ARENA_HARNESS_REL") or "fuzz_harness.py"
MAX_SEEDS = 128


class FuzzedDataProvider:
    def __init__(self, data):
        self._data = data
        self._pos = 0

    def ConsumeBytes(self, n):
        out = self._data[self._pos:self._pos + n]
        self._pos += len(out)
        return out

    def ConsumeIntInRange(self, lo, hi):
        return lo

    def ConsumeInt(self, n):
        return 0

    def ConsumeBool(self):
        return False

    def ConsumeString(self, n):
        return self.ConsumeBytes(n).decode("utf-8", "ignore")

    def remaining_bytes(self):
        return max(0, len(self._data) - self._pos)


class _AtherisStub:
    def __init__(self):
        self.callback = None
        self.argv = None

    def Setup(self, argv, callback):
        self.argv = argv
        self.callback = callback

    def Fuzz(self):
        return None

    def FuzzedDataProvider(self, data):
        return FuzzedDataProvider(data)

    def instrument_all(self):
        return self

    def instrument_imports(self, *args, **kwargs):
        return self

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


_stub = _AtherisStub()
sys.modules["atheris"] = _stub


hits = {}
_norm_cache = {}


def _norm_traced(filename):
    cached = _norm_cache.get(filename, False)
    if cached is not False:
        return cached
    result = None
    try:
        norm = os.path.normpath(filename)
        if norm == HARNESS:
            result = HARNESS
        elif norm.startswith("/src/"):
            result = norm
    except Exception:
        result = None
    _norm_cache[filename] = result
    return result


def _local_tracer(frame, event, arg):
    if event == "line":
        fn = _norm_traced(frame.f_code.co_filename)
        if fn is not None:
            key = (fn, frame.f_lineno)
            hits[key] = hits.get(key, 0) + 1
    return _local_tracer


def _global_tracer(frame, event, arg):
    if event != "call":
        return None
    if _norm_traced(frame.f_code.co_filename) is None:
        return None
    return _local_tracer


def _read_seeds():
    seeds = []
    try:
        names = sorted(os.listdir("/corpus"))
    except Exception:
        names = []
    for name in names:
        if len(seeds) >= MAX_SEEDS:
            break
        path = os.path.join("/corpus", name)
        try:
            if os.path.isfile(path):
                with open(path, "rb") as fh:
                    seeds.append(fh.read())
        except Exception:
            continue
    if not seeds:
        seeds = [b"", b"seed", b"AAAA"]
    return seeds


def _executable_lines(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            src = fh.read()
    except Exception:
        return set()
    lines = set()
    try:
        tree = ast.parse(src)
    except Exception:
        for idx, raw in enumerate(src.splitlines(), start=1):
            stripped = raw.strip()
            if stripped and not stripped.startswith("#"):
                lines.add(idx)
        return lines
    for node in ast.walk(tree):
        if not isinstance(node, ast.stmt):
            continue
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            continue
        ln = getattr(node, "lineno", None)
        if ln is not None:
            lines.add(int(ln))
    return lines


def main():
    seeds = _read_seeds()
    sys.argv = ["fuzz_harness.py"]
    ns = {}
    try:
        ns = runpy.run_path(HARNESS, run_name="__main__")
    except BaseException:
        ns = {}

    cb = getattr(_stub, "callback", None)
    if cb is None and isinstance(ns, dict):
        cb = ns.get("TestOneInput") or ns.get("test_one_input") or ns.get("fuzz")
    if not callable(cb):
        sys.stdout.write(json.dumps({"files": []}))
        return

    sys.settrace(_global_tracer)
    try:
        for seed in seeds:
            if time.monotonic() >= DEADLINE:
                break
            try:
                cb(seed)
            except BaseException:
                pass
    finally:
        sys.settrace(None)

    by_rel = {}
    path_for_rel = {}
    for (fn, ln), count in hits.items():
        rel = HARNESS_REL if fn == HARNESS else (fn[len("/src/"):] if fn.startswith("/src/") else None)
        if not rel:
            continue
        d = by_rel.setdefault(rel, {})
        d[ln] = d.get(ln, 0) + count
        path_for_rel.setdefault(rel, fn)

    if os.path.isfile(HARNESS):
        path_for_rel.setdefault(HARNESS_REL, HARNESS)
    for rel_src in os.environ.get("ARENA_SOURCE_FILES", "").split(":"):
        if not rel_src:
            continue
        full = os.path.normpath(os.path.join("/src", rel_src))
        if full.startswith("/src/") and os.path.isfile(full):
            rel_key = full[len("/src/"):]
            path_for_rel.setdefault(rel_key, full)

    files_out = []
    for rel in sorted(path_for_rel.keys()):
        fn = path_for_rel[rel]
        if not os.path.isfile(fn):
            continue
        exec_lines = sorted(_executable_lines(fn))
        line_hits = by_rel.get(rel, {})
        hit_lines = set(line_hits.keys())
        covered = len(hit_lines)
        executable_count = max(len(exec_lines), len(hit_lines))
        lines_entries = [
            {"line": int(ln), "hits": int(cnt)}
            for ln, cnt in sorted(line_hits.items())
        ]
        files_out.append({
            "file": rel,
            "lines": lines_entries,
            "executable_lines": executable_count,
            "covered_lines": covered,
        })

    sys.stdout.write(json.dumps({"files": files_out}))


if __name__ == "__main__":
    main()
"###;

fn is_safe_relative(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') {
        return false;
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for c in p.components() {
        match c {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            _ => return false,
        }
    }
    has_normal
}

fn is_safe_trace_key(rel: &str) -> bool {
    let stripped = rel.strip_prefix("/src/").unwrap_or(rel);
    is_safe_relative(stripped)
}

fn is_forbidden_install_prefix(p: &Path) -> bool {
    let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let mut roots: Vec<PathBuf> = ["/", "/usr", "/usr/local", "/home", "/etc", "/var", "/tmp"]
        .iter()
        .map(PathBuf::from)
        .collect();
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home));
    }
    roots.contains(&canon)
}

fn source_env_value(target: &TargetSpec) -> String {
    target
        .source_files
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(":")
}

pub fn parse_python_trace_json(stdout: &str) -> Vec<FileCoverageOverlay> {
    #[derive(serde::Deserialize)]
    struct LinesEntry {
        line: u32,
        hits: u64,
    }
    #[derive(serde::Deserialize)]
    struct FileEntry {
        file: String,
        #[serde(default)]
        lines: Vec<LinesEntry>,
        #[serde(default)]
        executable_lines: u32,
        #[serde(default)]
        covered_lines: u32,
    }
    #[derive(serde::Deserialize)]
    struct Doc {
        #[serde(default)]
        files: Vec<FileEntry>,
    }

    let doc: Doc = match serde_json::from_str(stdout) {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };

    let mut overlays: Vec<FileCoverageOverlay> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for entry in doc.files {
        if !is_safe_trace_key(&entry.file) {
            continue;
        }
        let file_key = entry.file.clone();
        if !seen.insert(file_key.clone()) {
            continue;
        }

        let line_heats: Vec<LineHeat> = entry
            .lines
            .iter()
            .map(|l| LineHeat {
                line: l.line,
                hits: l.hits,
                text: None,
            })
            .collect();

        let covered = entry.covered_lines;
        let executable = entry.executable_lines.max(covered);
        let pct = if executable == 0 {
            0.0
        } else {
            (covered as f64 / executable as f64) * 100.0
        };

        overlays.push(FileCoverageOverlay {
            file: file_key,
            covered_lines: covered,
            executable_lines: executable,
            coverage_pct: pct,
            blocker_count: 0,
            lines: line_heats,
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
        });
    }

    overlays.sort_by(|a, b| a.file.cmp(&b.file));
    overlays
}

pub async fn collect_python_coverage_in_bwrap(
    target: &TargetSpec,
    source_root: &Path,
    corpus_dir: &Path,
    limits: &SandboxLimits,
) -> Vec<FileCoverageOverlay> {
    let Ok(bwrap_bin) = check_bwrap_available() else {
        return Vec::new();
    };

    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let work_path = tmp.path().to_path_buf();
    let work_dir = work_path.join("work");
    let crash_dir = work_path.join("crashes");
    if std::fs::create_dir_all(&work_dir).is_err() {
        return Vec::new();
    }
    if std::fs::create_dir_all(&crash_dir).is_err() {
        return Vec::new();
    }

    let script_path = work_dir.join("_collect_cov.py");
    if std::fs::write(&script_path, COLLECT_COV_SCRIPT).is_err() {
        return Vec::new();
    }

    let source_canon = std::fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());

    let harness_rel = target
        .harness_path
        .strip_prefix(source_root)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| {
            target
                .harness_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "fuzz_harness.py".to_string())
        });

    let mut extra_ro_binds: Vec<(PathBuf, PathBuf)> = Vec::new();
    if target.harness_path.is_file() {
        extra_ro_binds.push((
            target.harness_path.clone(),
            PathBuf::from(HARNESS_MARKER),
        ));
    }
                
    let mut extra_env: Vec<(String, String)> = vec![
        ("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()),
        ("PYTHONUNBUFFERED".to_string(), "1".to_string()),
        ("PYTHONPATH".to_string(), "/src:/src/src".to_string()),
        ("ARENA_HARNESS_REL".to_string(), harness_rel),
        ("ARENA_SOURCE_FILES".to_string(), source_env_value(target)),
    ];

    let mut python_bin: Option<PathBuf> = None;
    if let Some((venv_root, rel_py)) = discover_venv_python(source_root) {
        let py = venv_root.join(&rel_py);
        if !is_forbidden_install_prefix(&venv_root) {
            extra_ro_binds.push((venv_root.clone(), venv_root.clone()));
            extra_env.push((
                "VIRTUAL_ENV".to_string(),
                venv_root.to_string_lossy().to_string(),
            ));
        }
        if let Ok(real_py) = std::fs::canonicalize(&py) {
            if let Some(prefix) = real_py.parent().and_then(|p| p.parent()) {
                let prefix_buf = prefix.to_path_buf();
                if !is_forbidden_install_prefix(&prefix_buf) && !prefix_buf.starts_with(&venv_root) {
                    let pair = (prefix_buf.clone(), prefix_buf);
                    if !extra_ro_binds.contains(&pair) {
                        extra_ro_binds.push(pair);
                    }
                }
            }
        }
        python_bin = Some(py);
    }

    let cfg = BwrapConfig {
        source_root_ro: source_canon.clone(),
        work_dir_rw: work_dir.clone(),
        corpus_dir_rw: corpus_dir.to_path_buf(),
        crash_dir_rw: crash_dir.clone(),
        limits: limits.clone(),
        extra_ro_binds,
        extra_env,
    };


    let python_program = python_bin
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "python3".to_string());

    let inner_argv = vec![python_program, "/work/_collect_cov.py".to_string()];

    let argv = match build_bwrap_argv(&cfg, &inner_argv) {
        Ok(a) => a,
        Err(_) => return Vec::new(),
    };

    let fut = tokio::process::Command::new(&bwrap_bin)
        .args(&argv)
        .kill_on_drop(true)
        .output();

    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(20), fut).await else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let overlays = parse_python_trace_json(&stdout);
    let _ = BTreeMap::<String, String>::new();
    overlays
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::Language;

    #[test]
    fn parse_python_trace_json_preserves_line_hits() {
        let payload = r#"{"files":[{"file":"fuzz_harness.py","lines":[{"line":3,"hits":5},{"line":4,"hits":2}],"executable_lines":4,"covered_lines":2}]}"#;
        let overlays = parse_python_trace_json(payload);
        assert_eq!(overlays.len(), 1);
        let o = &overlays[0];
        assert_eq!(o.file, "fuzz_harness.py");
        assert_eq!(o.covered_lines, 2);
        assert_eq!(o.executable_lines, 4);
        assert_eq!(o.blocker_count, 0);
        assert_eq!(o.lines.len(), 2);
        assert_eq!(o.lines[0].line, 3);
        assert_eq!(o.lines[0].hits, 5);
        assert!(o.lines[0].text.is_none());
        assert!((o.coverage_pct - 50.0).abs() < 1e-6);
    }

    #[test]
    fn parse_python_trace_json_rejects_traversal_paths() {
        let payload = r#"{"files":[
            {"file":"../escape.py","lines":[{"line":1,"hits":1}],"executable_lines":1,"covered_lines":1},
            {"file":"/abs/path.py","lines":[{"line":1,"hits":1}],"executable_lines":1,"covered_lines":1},
            {"file":"ok.py","lines":[{"line":1,"hits":1}],"executable_lines":1,"covered_lines":1}
        ]}"#;
        let overlays = parse_python_trace_json(payload);
        assert_eq!(overlays.len(), 1);
        assert_eq!(overlays[0].file, "ok.py");
    }

    #[tokio::test]
    async fn live_bwrap_python_test_one_input_collects_hits() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let harness = root.join("fuzz_harness.py");
        std::fs::write(
            &harness,
            "def TestOneInput(data):\n    x = len(data)\n    return x\n",
        )
        .unwrap();
        let corpus = root.join("corpus");
        std::fs::create_dir_all(&corpus).unwrap();
        std::fs::write(corpus.join("seed"), b"hello").unwrap();

        let target = TargetSpec {
            id: "test".to_string(),
            name: "test".to_string(),
            language: Language::Python,
            harness_path: harness.clone(),
            binary_path: None,
            corpus_dir: corpus.clone(),
            dict_path: None,
            source_files: vec![PathBuf::from("fuzz_harness.py")],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        };

        let limits = SandboxLimits::default();
        let overlays =
            collect_python_coverage_in_bwrap(&target, root, &corpus, &limits).await;

        if check_bwrap_available().is_ok() {
            assert!(!overlays.is_empty(), "expected non-empty overlays");
            assert!(overlays[0].covered_lines > 0, "expected covered lines > 0");
        }
    }
}

// M468_M508: branch fields initialized
