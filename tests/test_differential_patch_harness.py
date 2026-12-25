"""Live dual-binary bwrap patch verification proof for differential_patch_harness."""

from __future__ import annotations

import json

import pytest

from fuzzer_llm.verification.differential_patch_harness import verify_c_security_patch

PRE_PATCH_SOURCE = """\
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    char *b = malloc(8);
    memcpy(b, Data, Size);
    volatile char c = b[0];
    (void)c;
    free(b);
    return 0;
}
"""

POST_PATCH_SOURCE = """\
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size > 8) return 0;
    char *b = malloc(8);
    memcpy(b, Data, Size);
    volatile char c = b[0];
    (void)c;
    free(b);
    return 0;
}
"""


def test_refuses_without_danger_flag() -> None:
    with pytest.raises(PermissionError):
        verify_c_security_patch(
            pre_patch_source="",
            post_patch_source="",
            poc_seed=b"A",
            dangerously_execute_created_code=False,
        )


def test_live_bwrap_verifies_real_asan_heap_overflow_fix_and_benign_regression() -> None:
    rep = verify_c_security_patch(
        pre_patch_source=PRE_PATCH_SOURCE,
        post_patch_source=POST_PATCH_SOURCE,
        poc_seed=b"A" * 24,
        benign_seeds=[b"ok", b"12345678"],
        dangerously_execute_created_code=True,
    )
    assert rep.verdict == "PATCH_VERIFIED"
    assert rep.pre_patch_poc.crashed is True
    assert rep.post_patch_poc.crashed is False
    assert rep.benign_total == 2
    assert rep.benign_passed == 2
    assert rep.benign_failures == []
    json.dumps(rep.to_dict())
    assert "PATCH_VERIFIED" in rep.to_markdown()


def test_live_bwrap_detects_incomplete_patch() -> None:
    rep = verify_c_security_patch(
        pre_patch_source=PRE_PATCH_SOURCE,
        post_patch_source=PRE_PATCH_SOURCE,
        poc_seed=b"A" * 24,
        dangerously_execute_created_code=True,
    )
    assert rep.verdict == "PATCH_INCOMPLETE"
    assert rep.post_patch_poc.crashed is True
