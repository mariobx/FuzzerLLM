from __future__ import annotations

import json

__all__ = ["render_aflpp_c_mutator", "render_aflpp_python_mutator"]


def render_aflpp_python_mutator(tokens: list[str], *, max_size: int = 4096) -> str:
    """Render a pure-Python AFL++ python mutator (zero execution)."""
    unique = []
    seen = set()
    for tok in tokens:
        if tok not in seen:
            seen.add(tok)
            unique.append(tok)
    capped = unique[:64]

    tokens_literal = json.dumps(capped)

    return f'''"""Auto-generated pure-Python AFL++ python_mutator. Zero execution."""

import random

_rng = random.Random(0)

TOKENS = {tokens_literal}

_MAX_SIZE = {max_size}


def init(seed: int | None = None) -> None:
    global _rng
    _rng = random.Random(seed if seed is not None else 0)


def fuzz(buf: bytearray, add_buf: bytearray | None, max_size: int = {_max_size}) -> bytearray:
    if not TOKENS:
        return buf
    chosen = _rng.choice(TOKENS)
    if _rng.random() < 0.5:
        buf.extend(chosen.encode())
    else:
        buf.append(chosen.encode()[0])
    if len(buf) > max_size:
        buf.truncate(max_size)
    return buf


def deinit() -> None:
    return None
'''


def render_aflpp_c_mutator(tokens: list[str], *, max_size: int = 4096) -> str:
    """Render a C skeleton for an AFL++ custom mutator with bounds checks."""
    escaped = ",\n    ".join(json.dumps(tok) for tok in tokens[:64])

    return f'''/* Auto-generated C AFL++ custom mutator skeleton. */
#include <stddef.h>
#include <string.h>

static const char *TOKENS[] = {{
    {escaped}
}};

static const size_t TOKEN_COUNT = {len(tokens[:64])};

static const size_t MAX_SIZE = {max_size};

void afl_custom_init(const char *path) {{ (void)path; }}

void *afl_custom_fuzz(void *data, size_t *size, size_t max_size, unsigned char **add_buf) {{
    if (TOKEN_COUNT == 0 || data == NULL || *size == 0) {{
        return data;
    }}
    size_t extra = strlen(TOKENS[0]);
    size_t new_size = *size + extra;
    if (new_size > MAX_SIZE) {{
        new_size = MAX_SIZE;
    }}
    if (new_size > *size) {{
        memmove(data + *size, TOKENS[0], extra);
    }}
    *size = new_size;
    return data;
}}

void afl_custom_deinit(void) {{ }}
'''
