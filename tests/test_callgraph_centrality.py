from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.ingestion.callgraph_centrality import build_callgraph_report

PY_SRC = '''
def parse_entry(data):
    if isinstance(data, bytes):
        return decode_body(data)
    elif isinstance(data, str):
        return decode_body(data.encode())
    else:
        for chunk in data:
            decode_body(chunk)
    return None


def decode_body(buf):
    import pickle
    return pickle.loads(buf)


def trivial_helper(x):
    return x + 1
'''

C_SRC = '''
#include <string.h>

void copy_payload(char *dst, const char *src) {
    memcpy(dst, src, 64);
}

int handle_packet(const char *p, int n) {
    if (n < 0) {
        return -1;
    } else if (n == 0) {
        return 0;
    } else {
        char buf[64];
        copy_payload(buf, p);
        return 1;
    }
}
'''

RUST_SRC = '''
pub fn rust_parse(b: &[u8]) {
    unsafe {
        let _ = std::mem::transmute::<u8, i8>(0);
    }
}
'''


def test_multilang_callgraph_pagerank_and_blockers(tmp_path: Path) -> None:
    (tmp_path / "parser.py").write_text(PY_SRC)
    (tmp_path / "net.c").write_text(C_SRC)
    (tmp_path / "lib.rs").write_text(RUST_SRC)

    report = build_callgraph_report(tmp_path)

    assert report.files_scanned == 3
    assert report.total_functions >= 5
    assert report.total_edges >= 2

    by_name = {fn.name: fn for fn in report.ranked_targets}
    assert {"decode_body", "copy_payload", "parse_entry", "handle_packet", "trivial_helper"} <= set(by_name)

    trivial = by_name["trivial_helper"].fuzz_roi_score
    for target in ("decode_body", "copy_payload", "parse_entry", "handle_packet"):
        assert by_name[target].fuzz_roi_score > trivial, f"{target} should outrank trivial_helper"

    assert len(report.frontier_blockers) >= 1

    payload = report.to_dict()
    assert payload["files_scanned"] == 3
    json.dumps(payload)

    markdown = report.to_markdown()
    assert "decode_body" in markdown
    assert "copy_payload" in markdown


def test_empty_directory_safe(tmp_path: Path) -> None:
    report = build_callgraph_report(tmp_path)

    assert report.total_functions == 0
    assert report.total_edges == 0
    assert report.ranked_targets == []
    assert report.files_scanned == 0


def test_real_fuzzerllm_ingestion_smoke() -> None:
    target = Path("src/fuzzer_llm/ingestion")
    if not target.is_dir():
        return

    report = build_callgraph_report(target)

    assert report.files_scanned >= 5
    assert report.total_functions >= 10
