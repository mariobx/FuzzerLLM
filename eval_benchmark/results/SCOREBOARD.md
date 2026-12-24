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

## Wave F & G Live Real-OSS Proofs (`auto` Sandbox -> Zero-Network `bwrap`)

- **`cjson` (C, 4/4 `passed_with_cov`, `7,101,320` execs, `ready_for_pr: 4/4`, `lifecycle_warnings=0`):**
  - `cJSON_PrintBuffered_1317`: `cov=644`, `ft=3,916`, `717,324` execs
  - `cJSON_PrintPreallocated_1348`: `cov=631`, `ft=3,913`, `801,052` execs
  - `cJSON_ParseWithLengthOpts_1147`: `cov=481`, `ft=3,080`, `624,929` execs (G2FUZZ: 16/16 unique seeds)
  - `cJSON_CreateRaw_2581`: `cov=38`, `ft=39`, `4,958,015` execs
- **`inih` (C, 2/4 `passed_with_cov`, `2,035,166` execs):**
  - `ini_parse_stream_95`: `cov=99`, `ft=673`, `1,198,075` execs
  - `ini_parse_file_278`: `cov=79`, `ft=508`, `762,454` execs
  - `ini_parse_285`: `crash_candidate` (`cov=81`, `74,637` execs) → `FalseCrashReducer` flagged `conf=low, fp=True, origin=harness, min=200B`
- **`json5` (JS via `node` + offline `@jazzer.js/core` shim in `bwrap`, 3/4 `passed_with_cov`):**
  - `processLexState_187`: `passed_with_cov` (12 seeds)
  - `processParseState_895`: `passed_with_cov` (11 seeds)
  - `parse_24`: `passed_with_cov` (unlocked by offline `@jazzer.js/core` `FuzzedDataProvider` shim!)
  - `parseArgs_78`: caught real `TypeError: parseArgs is not a function` harness-import bug
- **Corpus Health (`fuzzerllm corpus-health`):**
  - `cjson`: 4 bundles, **64 seeds (63 unique, 3.29 bits/byte)** — zero warnings
  - `tomli`: 5 bundles, **74 seeds (74 unique, 3.16 bits/byte)** — zero warnings

## Wave J Live Real-OSS Proofs (`auto` Sandbox -> Zero-Network `bwrap`)

- **`sqlparse` (Python post-Wave-I, `3 GOLD (q=100.0) / 2 SILVER / 0 repairs`, `5/5 passed_with_cov`, `0 blind`, `494,944` execs):**
  - `parse_20`: `cov=421`, `ft=1,476`, `3,629` execs
  - `parsestream_32`: `cov=417`, `ft=1,380`, `4,652` execs
  - `format_46`: `cov=211`, `ft=627`, `17,119` execs
  - `Lexer.get_tokens_106`: `cov=58`, `ft=187`, `25,276` execs
  - `find_delimited_spans_79`: `cov=24`, `ft=74`, `444,268` execs
- **`rust-semver` (Rust via `rustc` in `bwrap`, `3 GOLD / 1 REJECTED`, `4/4` syntax-checked clean):**
  - `Version.parse_422`, `VersionReq.parse_507`, `Comparator.parse_526`, `Identifier.new_unchecked_104`
- **`fuzzerllm audit-bundles` on `cjson`:** **`clean_bundles: 4/4`** (`fake_def=True lifecycle=True oss_fuzz=True`, `seeds=12–28`, `entropy=2.94–3.51`).
- **SARIF 2.1.0 Crash Export (`crash_to_sarif.py` on `buggy_packet.c`):** exported 2 results (`error 0f5cb3ba2c86 buggy_packet.c`, `warning a8c8f14b4eaf /work/fuzz_target.c`).
