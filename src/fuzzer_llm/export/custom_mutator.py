from __future__ import annotations

import json

__all__ = ["render_aflpp_c_mutator", "render_aflpp_python_mutator"]


def _dedupe_tokens(tokens: list[str], *, limit: int = 64) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        if not tok or tok in seen:
            continue
        seen.add(tok)
        unique.append(tok)
        if len(unique) >= limit:
            break
    return unique


def render_aflpp_python_mutator(tokens: list[str], *, max_size: int = 4096) -> str:
    """Render a pure-Python AFL++ python mutator (zero execution)."""
    capped = _dedupe_tokens(tokens)
    tokens_literal = json.dumps(capped)

    return f'''"""Auto-generated pure-Python AFL++ python_mutator. Zero execution."""

import random

_rng = random.Random(0)

TOKENS = {tokens_literal}

_MAX_SIZE = {max_size}


def init(seed: int | None = None) -> None:
    global _rng
    _rng = random.Random(seed if seed is not None else 0)


def fuzz(buf: bytearray, add_buf: bytearray | None, max_size: int = {max_size}) -> bytearray:
    if not TOKENS:
        return buf
    chosen = _rng.choice(TOKENS)
    if not chosen:
        return buf
    encoded = chosen.encode()
    if _rng.random() < 0.5:
        buf.extend(encoded)
    else:
        buf.append(encoded[0])
    if len(buf) > max_size:
        del buf[max_size:]
    return buf


def deinit() -> None:
    return None
'''


def render_aflpp_c_mutator(tokens: list[str], *, max_size: int = 4096) -> str:
    """Render a C skeleton for an AFL++ custom mutator with bounds checks."""
    capped = _dedupe_tokens(tokens)
    if capped:
        array_body = ",\n    ".join(json.dumps(tok) for tok in capped)
    else:
        array_body = "NULL"

    return f'''/* Auto-generated C AFL++ custom mutator skeleton. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char *TOKENS[] = {{
    {array_body}
}};

static const size_t TOKEN_COUNT = {len(capped)};

static const size_t MAX_SIZE = {max_size};

typedef struct {{
    uint8_t *buf;
    size_t cap;
}} mutator_state_t;

void *afl_custom_init(void *afl, unsigned int seed) {{
    (void)afl;
    (void)seed;
    mutator_state_t *st = (mutator_state_t *)calloc(1, sizeof(*st));
    return st;
}}

size_t afl_custom_fuzz(
    void *data,
    uint8_t *buf,
    size_t buf_size,
    uint8_t **out_buf,
    uint8_t *add_buf,
    size_t add_buf_size,
    size_t max_size
) {{
    (void)add_buf;
    (void)add_buf_size;
    if (out_buf == NULL) {{
        return 0;
    }}
    *out_buf = buf;
    if (data == NULL || buf == NULL || TOKEN_COUNT == 0 || max_size == 0) {{
        return buf_size;
    }}
    size_t limit = max_size < MAX_SIZE ? max_size : MAX_SIZE;
    if (buf_size >= limit || TOKENS[0] == NULL) {{
        return buf_size <= limit ? buf_size : limit;
    }}
    mutator_state_t *st = (mutator_state_t *)data;
    if (st->cap < limit) {{
        uint8_t *grown = (uint8_t *)realloc(st->buf, limit);
        if (grown == NULL) {{
            return buf_size;
        }}
        st->buf = grown;
        st->cap = limit;
    }}
    memcpy(st->buf, buf, buf_size);
    size_t extra = strlen(TOKENS[0]);
    size_t avail = limit - buf_size;
    size_t copy_len = extra < avail ? extra : avail;
    if (copy_len > 0) {{
        memcpy(st->buf + buf_size, TOKENS[0], copy_len);
    }}
    *out_buf = st->buf;
    return buf_size + copy_len;
}}

void afl_custom_deinit(void *data) {{
    mutator_state_t *st = (mutator_state_t *)data;
    if (st != NULL) {{
        free(st->buf);
        free(st);
    }}
}}
'''
