"""Tests for fuzzer_llm.ingestion.api_contract_miner."""

import json
import time
from pathlib import Path

from fuzzer_llm.ingestion.api_contract_miner import (
    mine_api_contracts_from_source,
    mine_api_contracts_in_directory,
)


def test_mine_c_contracts_and_lifecycle_pairs() -> None:
    c_source = """\
#include <stddef.h>
#include <assert.h>

struct parser_ctx { int dummy; };

struct parser_ctx *parser_init(void) {
    struct parser_ctx *ctx = (struct parser_ctx *)malloc(sizeof(struct parser_ctx));
    return ctx;
}

int parser_parse(struct parser_ctx *ctx, const unsigned char *data, size_t len) {
    assert(ctx != NULL);
    if (len < 8) return -1;
    if (len % 4 != 0) return -2;
    return 0;
}

void parser_free(struct parser_ctx *ctx) {
    free(ctx);
}
"""
    rep = mine_api_contracts_from_source(c_source, language="c", file_path="parser.c")

    # lifecycle pair detection
    assert len(rep.lifecycle_pairs) >= 1
    pair = rep.lifecycle_pairs[0]
    assert pair.init_func == "parser_init"
    assert pair.destroy_func == "parser_free"
    assert pair.prefix == "parser"

    # contract kinds present
    kinds = {c.kind for c in rep.contracts}
    assert "assertion_precondition" in kinds
    assert "min_size" in kinds
    assert "alignment" in kinds

    # harness preamble hints non-empty
    assert len(rep.harness_preamble_hints) > 0

    # to_dict serializable
    d = rep.to_dict()
    json.dumps(d)

    # to_markdown non-empty
    md = rep.to_markdown()
    assert len(md) > 0


def test_mine_python_and_rust_and_directory_and_redos_safety(tmp_path: Path) -> None:
    # Create mod.py
    mod_py = tmp_path / "mod.py"
    mod_py.write_text(
        "def process(data):\n"
        "    assert data is not None\n"
        "    if len(data) < 4:\n"
        "        return -1\n"
        "    return 0\n",
        encoding="utf-8",
    )

    # Create lib.rs
    lib_rs = tmp_path / "lib.rs"
    lib_rs.write_text(
        "pub fn ctx_new() -> Box<[u8]> { vec![0u8; 16].into_boxed_slice() }\n"
        "pub fn ctx_destroy(buf: &mut [u8]) { buf.fill(0); }\n"
        "pub fn parse(buf: &[u8]) -> i32 {\n"
        "    debug_assert!(!buf.is_empty());\n"
        "    0\n"
        "}\n",
        encoding="utf-8",
    )

    rep = mine_api_contracts_in_directory(tmp_path)
    assert rep.files_scanned == 2
    assert len(rep.contracts) >= 3
    assert len(rep.lifecycle_pairs) >= 1

    # ReDoS safety: 60KB single-line adversarial string with NUL bytes
    adversarial = "a" * 30000 + "\x00" * 30000
    start = time.monotonic()
    mine_api_contracts_from_source(adversarial, language="c", file_path="<adversarial>")
    elapsed = time.monotonic() - start
    assert elapsed < 0.5
