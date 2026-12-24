# M72 — Upgrade `oss_fuzz_pack.py` & `oss_fuzz_compliance.py` for Kotlin (`jvm`) & Swift (`swift`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers (2 disjoint files)

## Part A: `src/fuzzer_llm/export/oss_fuzz_pack.py`
1. Add to `_LANG_MAP`:
   - `"kotlin": "jvm"`
   - `"swift": "swift"`
2. Add to `_DOCKER_SUFFIX`:
   - `"jvm": "-jvm"`
   - `"swift": "-swift"`
3. In `render_project_yaml(...)`:
   - For `"jvm"` and `"go"`: `sanitizers = ["address"]`.
   - For `"swift"`: `sanitizers = ["address", "undefined"]`.
4. In `render_oss_fuzz_build_sh(...)`:
   - Fix pre-existing bug on lines 132–133:
     - `[ -f fuzz.dict ] && cp fuzz.dict $OUT/{target_name}.dict`
     - `[ -d seeds ] && zip -j $OUT/{target_name}_seed_corpus.zip seeds/*`
   - Add `elif lang == "jvm":` emitting official OSS-Fuzz JVM wrapper script (`kotlinc` + `$OUT/{target_name}` launching `$this_dir/jazzer_driver --agent_path=$this_dir/jazzer_agent_deploy.jar --cp=... --target_class={target_name}`).
   - Add `elif lang == "swift":` emitting official OSS-Fuzz Swift build steps (`precompile_swift`, `swift build -c release $SWIFTFLAGS`, `cp .build/release/{target_name} $OUT/`).

## Part B: `src/fuzzer_llm/verification/oss_fuzz_compliance.py`
1. Extend `Language` Literal to include `"kotlin"`, `"swift"`.
2. Fix pre-existing bug in `_missing_fields(text, fields)`:
   - Return `[field for field in fields if re.search(rf"^\s*{re.escape(field)}\s*:", text, re.MULTILINE) is None]` (check EVERY required field individually, not OR!).
3. Add `"kotlin"` and `"swift"` to `_HARNESS_RULES`:
   - `"kotlin": ("@JvmStatic", "fuzzerTestOneInput")`
   - `"swift": ('@_cdecl("LLVMFuzzerTestOneInput")', "LLVMFuzzerTestOneInput")`
4. Update `_primary_file(bundle_dir, language)`:
   - `"kotlin"`: `["FuzzTarget.kt", "harness.kt"]` (and fallback `.kt` glob).
   - `"swift"`: `["FuzzTarget.swift", "harness.swift"]` (and fallback `.swift` glob).
5. In `build.sh` checks:
   - `"kotlin"`: require `jazzer_driver` in `build.sh` (error code `"MISSING_JAZZER_DRIVER"`).
   - `"swift"`: require `swift build` in `build.sh` (error code `"MISSING_SWIFT_BUILD"`).

## Verification
- `ruff check src/fuzzer_llm/export/oss_fuzz_pack.py src/fuzzer_llm/verification/oss_fuzz_compliance.py`
- `pytest tests/test_m56_m57.py -q`
