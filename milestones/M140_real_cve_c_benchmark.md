# M140: C Memory-Safety Benchmark Target (`eval_benchmark/targets/c_parsers/`)

## Goal
Add a standalone C parser header/source pair (`buggy_packet.h` + `buggy_packet.c`) with realistic, spoiler-free memory bugs (checked-length off-by-one stack/heap write, null-pointer deref on malformed option, integer-overflow length wrap) so FuzzerLLM can benchmark C/libFuzzer + ASan/UBSan harness generation alongside Python.
