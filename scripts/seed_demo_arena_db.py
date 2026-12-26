#!/usr/bin/env python3
"""Seed demo Arena SQLite DB with two campaigns. Pure stdlib, no execution."""

import json
import sqlite3
import sys
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (
    id TEXT PRIMARY KEY, name TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL, ended_at_ms INTEGER,
    state TEXT NOT NULL, manifest_json TEXT NOT NULL,
    duration_limit_secs INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS telemetry_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id TEXT NOT NULL,
    ts_ms INTEGER NOT NULL, elapsed_secs INTEGER NOT NULL,
    aggregate_json TEXT NOT NULL, workers_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS crashes (
    id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL, signature TEXT NOT NULL,
    target_id TEXT NOT NULL, lane_id TEXT NOT NULL, host_id TEXT NOT NULL,
    severity TEXT NOT NULL, is_security_impact INTEGER NOT NULL,
    error_kind TEXT NOT NULL, top_frame TEXT NOT NULL,
    reproducibility_pct REAL NOT NULL, false_crash_risk TEXT NOT NULL,
    artifact_path TEXT NOT NULL, minimized_path TEXT, culprit_commit TEXT,
    stack_trace TEXT NOT NULL, payload_hex_preview TEXT NOT NULL,
    first_seen_ms INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS coverage_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id TEXT NOT NULL,
    target_id TEXT NOT NULL, ts_ms INTEGER NOT NULL,
    coverage_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS corpus_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id TEXT NOT NULL,
    ts_ms INTEGER NOT NULL, target_id TEXT NOT NULL, action TEXT NOT NULL,
    details_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS queue_sources (
    id TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, label TEXT NOT NULL,
    watch_enabled INTEGER NOT NULL, last_scan_ms INTEGER NOT NULL,
    discovered_count INTEGER NOT NULL, created_at_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS queue_items (
    id TEXT PRIMARY KEY, source_id TEXT NOT NULL, batch_label TEXT NOT NULL,
    target_id TEXT NOT NULL, name TEXT NOT NULL, language TEXT NOT NULL,
    harness_path TEXT NOT NULL UNIQUE, binary_path TEXT, corpus_dir TEXT NOT NULL,
    source_files_json TEXT NOT NULL, status TEXT NOT NULL, priority INTEGER NOT NULL,
    enabled INTEGER NOT NULL, pinned_workers INTEGER, build_log TEXT NOT NULL,
    last_error TEXT, execs_total INTEGER NOT NULL, cov_edges INTEGER NOT NULL,
    crashes_found INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
"""

# (target_id, language, engine, sanitizer, lane_id)
TARGETS = [
    ("c_tlv_parser", "c", "libfuzzer", "asan", "libfuzzer-asan"),
    ("rust_uri_decoder", "rust", "cargo_fuzz", "asan", "cargo-fuzz-asan"),
    ("py_yaml_loader", "python", "atheris", "none", "atheris-default"),
    ("go_json_router", "go", "go_fuzz", "none", "go-fuzz-race"),
]

PATCH_TLV = r"""--- a/src/tlv/parser.c
+++ b/src/tlv/parser.c
@@ -139,7 +139,9 @@ int tlv_decode_frame(const uint8_t *buf, size_t len) {
     if (len < 4) return -1;
     uint32_t frame_len = read_be32(buf);
-    const uint8_t *payload = buf + 4;
+    if (frame_len > len - 4) return -1;
+    const uint8_t *payload = buf + 4;
     return dispatch_frame(payload, frame_len);
 }
"""

PATCH_RUST = r"""--- a/src/uri/decoder.rs
+++ b/src/uri/decoder.rs
@@ -70,7 +70,10 @@ pub fn decode(s: &str) -> String {
     let bytes = s.as_bytes();
-    let b = bytes[i];
+    let Some(&b) = bytes.get(i) else {
+        break;
+    };
     if b == b'%' { push_hex(&bytes, &mut i); }
     else { out.push(b as char); i += 1; }
 }
"""


def _build_targets(out_dir):
    """Build TargetSpec-conforming target dicts and ensure harness/corpus dirs exist."""
    harness_dir = out_dir / "harnesses"
    harness_dir.mkdir(parents=True, exist_ok=True)
    targets = []
    for tid, lang, eng, san, lane_id in TARGETS:
        harness_path = harness_dir / f"{tid}.fuzz"
        harness_path.write_text(
            f"# placeholder fuzz harness for {tid} ({lang}/{eng}/{san})\n"
        )
        corpus_dir = out_dir / "corpus" / tid
        corpus_dir.mkdir(parents=True, exist_ok=True)
        targets.append({
            "id": tid,
            "name": tid.replace("_", " ").title(),
            "language": lang,
            "harness_path": str(harness_path),
            "binary_path": None,
            "corpus_dir": str(corpus_dir),
            "dict_path": None,
            "source_files": [],
            "lanes": [{
                "id": lane_id,
                "engine": eng,
                "sanitizer": san,
                "binary_path": None,
                "extra_args": [],
            }],
        })
    return targets


def _seed_coverage_snapshots(conn, cid, ended_ms, scale):
    """Insert TargetCoverageReport rows into coverage_snapshots for all 4 targets."""
    specs = [
        {
            "target_id": "c_tlv_parser",
            "file": "src/tlv/parser.c",
            "fn": "tlv_decode_frame",
            "kind": "magic_bytes_check",
            "covered": 142,
            "exec": 180,
            "prio": 92,
            "static_reachable_functions": 18,
            "dynamically_hit_functions": 14,
        },
        {
            "target_id": "rust_uri_decoder",
            "file": "src/uri/decoder.rs",
            "fn": "decode_percent_seq",
            "kind": "utf8_boundary",
            "covered": 152,
            "exec": 180,
            "prio": 88,
            "static_reachable_functions": 22,
            "dynamically_hit_functions": 17,
        },
        {
            "target_id": "py_yaml_loader",
            "file": "src/yaml/loader.py",
            "fn": "parse_nested_alias",
            "kind": "recursion_guard",
            "covered": 118,
            "exec": 165,
            "prio": 81,
            "static_reachable_functions": 31,
            "dynamically_hit_functions": 24,
        },
        {
            "target_id": "go_json_router",
            "file": "src/router/json_router.go",
            "fn": "match_route_token",
            "kind": "checksum_guard",
            "covered": 148,
            "exec": 195,
            "prio": 76,
            "static_reachable_functions": 26,
            "dynamically_hit_functions": 20,
        },
    ]
    clamped = min(0.98, scale)
    ts_ms = ended_ms - 5000
    for spec in specs:
        exec_lines = spec["exec"]
        covered = min(int(round(spec["covered"] * clamped)), exec_lines)
        line_cov_pct = round(covered / exec_lines * 100.0, 2)
        total_branches_covered = int(covered // 3)
        total_branches = int(exec_lines // 2)
        branch_cov_pct = round(total_branches_covered / total_branches * 100.0, 2)

        file_entry = spec["file"]
        fn_name = spec["fn"]
        kind = spec["kind"]
        prio = spec["prio"]

        partial_branches = [
            {
                "file": file_entry,
                "line": covered + 5,
                "col": 12,
                "taken_count": int(covered * 0.3),
                "not_taken_count": int(covered * 0.1),
            }
        ]

        lines_heat = [
            {"line": covered // 4, "hits": int(covered * 0.5), "text": f"    // hit path {covered // 4}"},
            {"line": covered // 2, "hits": int(covered * 0.3), "text": f"    if guard_{fn_name}() {{ return; }}"},
            {"line": covered - 1, "hits": int(covered * 0.8), "text": f"    result = process({fn_name}, buf);"},
        ]

        files_list = [
            {
                "file": file_entry,
                "covered_lines": covered,
                "executable_lines": exec_lines,
                "coverage_pct": line_cov_pct,
                "blocker_count": 1,
                "lines": lines_heat,
                "branches_covered": total_branches_covered,
                "branches_total": total_branches,
                "branch_coverage_pct": branch_cov_pct,
                "partial_branches": partial_branches,
            }
        ]

        blockers_list = [
            {
                "file": file_entry,
                "line": exec_lines - 10,
                "function_name": fn_name,
                "blocker_kind": kind,
                "uncovered_descendants": max(1, (exec_lines - covered) // 4),
                "priority_score": prio,
                "is_unreached": False,
            }
        ]

        report = {
            "target_id": spec["target_id"],
            "static_reachable_functions": spec["static_reachable_functions"],
            "dynamically_hit_functions": spec["dynamically_hit_functions"],
            "total_covered_lines": covered,
            "total_executable_lines": exec_lines,
            "line_coverage_pct": line_cov_pct,
            "files": files_list,
            "blockers": blockers_list,
            "total_branches_covered": total_branches_covered,
            "total_branches": total_branches,
            "branch_coverage_pct": branch_cov_pct,
            "partial_branches": partial_branches,
        }

        conn.execute(
            "INSERT INTO coverage_snapshots "
            "(campaign_id, target_id, ts_ms, coverage_json) VALUES (?, ?, ?, ?)",
            (cid, spec["target_id"], ts_ms, json.dumps(report)),
        )


def _seed_campaign(conn, out_dir, cid, name, started_ms, ended_ms, scale, crash_defs):
    """Insert one campaign with manifest, telemetry, crashes."""
    manifest = {
        "schema_version": 1, "campaign_name": name,
        "run_dir": str(out_dir), "source_root": str(out_dir / "src"),
        "git_commit": "80eaac9",
        "targets": _build_targets(out_dir),
    }
    conn.execute("INSERT INTO campaigns VALUES (?,?,?,?,?,?,?)",
                 (cid, name, started_ms, ended_ms, "completed", json.dumps(manifest), 600))
    # Seed files
    for tid, _, _, _, _ in TARGETS:
        cdir = out_dir / "corpus" / tid
        cdir.mkdir(parents=True, exist_ok=True)
        for i in range(6):
            (cdir / f"seed_{i}.bin").write_bytes(bytes([i, 0x7F, 0x01, 0x02] + [i * 17 % 256] * (12 + i * 40)))

    # Telemetry: 30 snapshots spanning [started_ms + 20_000, started_ms + 600_000]
    # Timestamps in milliseconds, never multiplied by 1000 twice.
    total_snapshots = 30
    span_ms = max(ended_ms - started_ms, 1)
    for idx in range(total_snapshots):
        step = idx + 1
        frac = step / float(total_snapshots)
        elapsed = int(round((span_ms / 1000.0) * frac))
        ts_ms = started_ms + int(round(span_ms * frac))
        cov = int((180 + 1240 * frac) * scale)
        eps = int((4200 + 1900 * frac) * scale)
        stab = round(97.5 + 1.7 * frac, 1)
        rss = round(64 + 84 * frac, 1)
        cpu = round(55 + 29 * frac, 1)

        # AggregateTelemetry: all 10 fields required
        agg = {
            "execs_per_sec": float(eps),
            "total_execs": int(eps * elapsed),
            "cov_edges": int(cov),
            "features": int(cov * 3),
            "corpus_count": int(24 + step * 4),
            "corpus_bytes": int((24 + step * 4) * 128),
            "unique_crashes": int(len(crash_defs)),
            "stability_pct": float(stab),
            "plateau_secs": 0,
            "anomalies": [],
        }

        # WorkerTelemetry: all 19 fields required per worker
        workers = []
        for t in TARGETS:
            w_eps = max(1, eps // 4)
            w_cov = max(1, cov // 4)
            w_corpus = 6 + step
            workers.append({
                "worker_id": f"worker-{t[0]}",
                "host_id": "local",
                "target_id": t[0],
                "lane_id": t[4],
                "engine": t[2],
                "language": t[1],
                "state": "running",
                "execs_per_sec": float(w_eps),
                "total_execs": int(w_eps * elapsed),
                "cov_edges": int(w_cov),
                "features": int(w_cov * 3),
                "corpus_count": int(w_corpus),
                "corpus_bytes": int(w_corpus * 128),
                "rss_mb": float(rss),
                "cpu_pct": float(cpu),
                "stability_pct": float(stab),
                "oom_count": 0,
                "timeout_count": 0,
                "leak_count": 0,
            })

        conn.execute(
            "INSERT INTO telemetry_snapshots "
            "(campaign_id,ts_ms,elapsed_secs,aggregate_json,workers_json) VALUES (?,?,?,?,?)",
            (cid, ts_ms, elapsed, json.dumps(agg), json.dumps(workers)))

    # Crashes: IDs strictly [a-zA-Z0-9._-], no colons.
    (out_dir / "crashes").mkdir(parents=True, exist_ok=True)
    crashes_dir = out_dir / "crashes"
    for i, c in enumerate(crash_defs):
        crash_id = c["id"]
        payload = bytes([0x7F, 0x01, 0x00, 0x10, 0xDE, 0xAD, 0xBE, 0xEF]) if i % 2 == 0 else b"%ZZ%"
        art = crashes_dir / f"{crash_id}.bin"
        art.write_bytes(payload)
        first_seen = started_ms + 300_000 + i * 60_000
        conn.execute(
            "INSERT INTO crashes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (crash_id, cid, c["sig"], c["target"], c["lane"], "local",
             c["sev"], int(c.get("sec", 0)), c["kind"], c["frame"],
             c.get("repro", 100.0), c.get("risk", "none"), str(art),
             None, c.get("commit"), c["stack"], payload.hex()[:64],
             first_seen, c["count"]))
    _seed_coverage_snapshots(conn, cid, ended_ms, scale)



def _seed_queue(conn, out_dir, now_ms):
    """Insert one queue source and one queue item per target."""
    conn.execute(
        "INSERT OR REPLACE INTO queue_sources "
        "(id, path, label, watch_enabled, last_scan_ms, discovered_count, created_at_ms) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "src-demo-harnesses",
            str(out_dir / "harnesses"),
            "Multi-Lang Audit Suite",
            1,
            now_ms,
            4,
            now_ms,
        ),
    )
    for idx, (tid, lang, _eng, _san, _lane) in enumerate(TARGETS):
        crashes_found = 2 if idx == 0 else (1 if idx < 3 else 0)
        conn.execute(
            "INSERT OR REPLACE INTO queue_items "
            "(id, source_id, batch_label, target_id, name, language, harness_path, "
            "binary_path, corpus_dir, source_files_json, status, priority, enabled, "
            "pinned_workers, build_log, last_error, execs_total, cov_edges, "
            "crashes_found, updated_at_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                f"q-{tid}",
                "src-demo-harnesses",
                "Multi-Lang Audit Suite",
                tid,
                tid.replace("_", " ").title(),
                lang,
                str(out_dir / "harnesses" / f"{tid}.fuzz"),
                None,
                str(out_dir / "corpus" / tid),
                "[]",
                "running",
                95 - idx * 8,
                1,
                1,
                "compiled with sanitizer instrumentation",
                None,
                899750,
                355,
                crashes_found,
                now_ms,
            ),
        )


def main():
    if len(sys.argv) != 2:
        print("usage: seed_demo_arena_db.py <out_dir>", file=sys.stderr)
        sys.exit(1)
    out_dir = Path(sys.argv[1]).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "arena_demo.db"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    conn.executescript(SCHEMA)

    now_ms = int(time.time() * 1000)

    crash1 = [
        {"id": "crash-tlv-oob-1", "sig": "heap-buffer-overflow@tlv_decode_frame:142", "target": "c_tlv_parser",
         "lane": "libfuzzer-asan", "sev": "critical", "sec": 1, "kind": "heap-buffer-overflow",
         "frame": "tlv_decode_frame src/tlv/parser.c:142",
         "stack": "#0 tlv_decode_frame src/tlv/parser.c:142\n#1 tlv_read_length:88\n", "commit": "80eaac9", "count": 14},
        {"id": "crash-tlv-oob-2", "sig": "heap-buffer-overflow@tlv_decode_frame:145", "target": "c_tlv_parser",
         "lane": "libfuzzer-asan", "sev": "high", "sec": 1, "kind": "heap-buffer-overflow",
         "frame": "tlv_decode_frame src/tlv/parser.c:145",
         "stack": "#0 tlv_decode_frame src/tlv/parser.c:145\n", "commit": "80eaac9", "count": 7, "repro": 95.0},
        {"id": "crash-rust-slice-panic", "sig": "index-out-of-bounds@uri::decoder.rs:73",
         "target": "rust_uri_decoder", "lane": "cargo-fuzz-asan", "sev": "medium",
         "kind": "index-out-of-bounds", "frame": "uri::decoder::decode src/uri/decoder.rs:73",
         "stack": "panicked at 'index out of bounds' src/uri/decoder.rs:73\n", "count": 5},
        {"id": "crash-py-recursion", "sig": "RecursionError@py_yaml_loader",
         "target": "py_yaml_loader", "lane": "atheris-default", "sev": "low",
         "kind": "RecursionError", "frame": "load_yaml py_yaml_loader.py:27",
         "stack": "RecursionError: maximum recursion depth exceeded\n", "count": 3, "risk": "low"},
    ]
    crash2 = [
        {"id": "baseline-tlv-oob-1", "sig": "heap-buffer-overflow@tlv_decode_frame:142", "target": "c_tlv_parser",
         "lane": "libfuzzer-asan", "sev": "high", "sec": 1, "kind": "heap-buffer-overflow",
         "frame": "tlv_decode_frame src/tlv/parser.c:142",
         "stack": "#0 tlv_decode_frame src/tlv/parser.c:142\n", "commit": "80eaac9", "count": 4},
        {"id": "baseline-rust-panic-1", "sig": "index-out-of-bounds@uri::decoder.rs:73",
         "target": "rust_uri_decoder", "lane": "cargo-fuzz-asan", "sev": "medium",
         "kind": "index-out-of-bounds", "frame": "uri::decoder::decode src/uri/decoder.rs:73",
         "stack": "panicked at 'index out of bounds' src/uri/decoder.rs:73\n", "count": 2},
    ]

    # Campaign 1 snapshots span now_ms - 600_000 .. now_ms - 10_000
    _seed_campaign(conn, out_dir, "camp-demo-main",
                   "Murmur + Parser Multi-Lang Audit (v2)",
                   now_ms - 600_000, now_ms - 10_000, 1.0, crash1)
    # Campaign 2 spans now_ms - 1_500_000 .. now_ms - 900_000
    _seed_campaign(conn, out_dir, "camp-demo-baseline",
                   "Baseline Pre-MOpt Run (v1)",
                   now_ms - 1_500_000, now_ms - 900_000, 0.82, crash2)

    _seed_queue(conn, out_dir, now_ms)
    conn.commit()
    conn.close()

    # Write patches matching crash IDs
    pdir = out_dir / "patches"
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "crash-tlv-oob-1.patch").write_text(PATCH_TLV)
    (pdir / "crash-rust-slice-panic.patch").write_text(PATCH_RUST)

    print(json.dumps({"db_path": str(db_path), "campaigns": 2, "snapshots": 60,
                      "crashes": 6, "patches": 2, "coverage_snapshots": 8}))


if __name__ == "__main__":
    main()