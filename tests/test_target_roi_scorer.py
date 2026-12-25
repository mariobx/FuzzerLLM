"""Deterministic tests for fuzzer_llm.ingestion.target_roi_scorer."""

from __future__ import annotations

import json
import time
from pathlib import Path

from fuzzer_llm.ingestion.target_roi_scorer import (
    RepoRoiReport,
    TargetRoiScore,
    score_repository_roi,
)

HTTP_TLV_PARSER_C = r"""
/* http_tlv_parser.c - parses HTTP/TLV headers with dangerous memory operations */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *buf;
    size_t len;
} HttpTlv;

HttpTlv *parse_http_tlv(const char *input, size_t input_len) {
    char *buf = (char *)malloc(input_len + 1);
    assert(buf != NULL);

    memcpy(buf, input, input_len);
    buf[input_len] = '\0';

    char *name = buf;
    char *value = buf;
    strcpy(value, name);

    if (input_len > 1024) {
        char *tmp = realloc(buf, input_len * 2);
        if (tmp != NULL) {
            buf = tmp;
        }
    }

    switch (input[0]) {
        case 'A':
            break;
        case 'B':
            break;
        case 'C':
            break;
        case 'D':
            break;
        case 'E':
            break;
        case 'F':
            break;
        case 'G':
            break;
        case 'H':
            break;
        case 'I':
            break;
        case 'J':
            break;
        case 'K':
            break;
        default:
            break;
    }

    return (HttpTlv *)buf;
}
"""

UNSAFE_DECODE_RS = r"""
/* unsafe_decode.rs - contains unsafe Rust code */
use std::slice;

pub fn decode_packet(data: &[u8]) -> Vec<u8> {
    let ptr = data.as_ptr();
    let len = data.len();

    unsafe {
        let slice: &[u8] = std::slice::from_raw_parts(ptr, len);
        return slice.to_vec();
    }
}
"""

HELLO_UTIL_PY = r"""
# hello_util.py - trivial utility
def add(a, b):
    return a + b
"""


def test_score_repo_ranks_c_parser_with_sinks_above_trivial_util(tmp_path: Path) -> None:
    (tmp_path / "http_tlv_parser.c").write_text(HTTP_TLV_PARSER_C)
    (tmp_path / "unsafe_decode.rs").write_text(UNSAFE_DECODE_RS)
    (tmp_path / "hello_util.py").write_text(HELLO_UTIL_PY)

    report = score_repository_roi(tmp_path)

    assert isinstance(report, RepoRoiReport)
    assert report.files_scanned == 3
    assert len(report.targets) == 3

    top = report.targets[0]
    assert isinstance(top, TargetRoiScore)
    assert top.file_path.endswith("http_tlv_parser.c")
    assert top.tier in ("CRITICAL", "HIGH")
    assert "memcpy" in top.dangerous_sinks

    bottom = report.targets[-1]
    assert bottom.file_path.endswith("hello_util.py")
    assert bottom.tier == "LOW"

    assert top.roi_score > bottom.roi_score

    # to_dict must be JSON-serializable
    dumped = json.dumps(report.to_dict())
    assert isinstance(dumped, str)
    assert "http_tlv_parser.c" in dumped

    # to_markdown must contain table separators
    md = report.to_markdown()
    assert isinstance(md, str)
    assert "|" in md


def test_empty_dir_and_50kb_redos_safe(tmp_path: Path) -> None:
    # Empty directory
    empty_report = score_repository_roi(tmp_path)
    assert isinstance(empty_report, RepoRoiReport)
    assert empty_report.files_scanned == 0
    assert empty_report.targets == []

    # 60KB single-line adversarial string (using .py to match supported extensions)
    big_string = "a" * 60_000
    adversarial_path = tmp_path / "adversarial.py"
    adversarial_path.write_text(big_string)

    start = time.perf_counter()
    report = score_repository_roi(tmp_path)
    elapsed = time.perf_counter() - start

    assert elapsed < 0.5
    assert isinstance(report, RepoRoiReport)
    assert report.files_scanned == 1
    assert len(report.targets) == 1
    assert isinstance(report.targets[0], TargetRoiScore)
