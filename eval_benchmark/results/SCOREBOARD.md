# FuzzerLLM Known-Bug Benchmark Scoreboard

| Model | Static Tiers | Verified | Cov-Pass | Blind | Name/Imp Err | Dict Err | Bug Hits | Avg Cov | Cost ($) | Gen (s) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `nous/deepseek/deepseek-v4.1-flash-1214:tee` | 0G/4S/0B/4R | 4 | 4 | 0 | 0 | 0 | 0 | 11.2 | 0.00812 | 470.4 |
| `nous/anthropic/claude-haiku-5.5` | 2G/6S/0B/0R | 8 | 6 | 0 | 0 | 0 | 2 | 9.2 | 0.01501 | 92.8 |

## Wave E Live Proofs (Zero-Network `bwrap`)

- **Crash Minimization & `FalseCrashReducer` (`fuzzerllm verify --minimize-crashes`):**
  - `buggy_packet.c` (`parse_packet_header`): ASan SEGV → **`8B`**, `confidence=high`, `origin=target`, `fp=False`
  - `buggy_packet.c` (`decode_packet_field`): ASan stack-buffer-overflow → **`69B`**, `fp=False`
  - `picohttpparser` (`phr_decode_chunked`, real OSS): `assert((size_t)ret <= bufsz)` → **`5B` (`b'\x000\r\ne'`)**, C `__assert_fail` in `/work/fuzz_target.c` now flagged `confidence=low`, `is_likely_false_positive=True`
- **Evolutionary Coverage Loop + G2FUZZ (`fuzzerllm evolve --g2fuzz-seeds` on real OSS `tomli`):**
  - `parse_basic_str_escape_583`: **15/15 unique G2FUZZ seeds**, gen 1 jumped **`45 → 288 cov` (`81 → 1,111 features`, 6.4× edges / 13.7× features)** in 57s; gen 2 preserved champion.
