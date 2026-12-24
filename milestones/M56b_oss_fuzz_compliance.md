# M56b — Google OSS-Fuzz Compliance Validator

## Target File
`src/fuzzer_llm/verification/oss_fuzz_compliance.py`

## Requirements
1. `OssFuzzIssue(BaseModel)`: `file: str`, `code: str`, `severity: Literal["error", "warning"]`, `message: str`.
2. `OssFuzzComplianceReport(BaseModel)`: `compliant: bool`, `issues: list[OssFuzzIssue] = Field(default_factory=list)`.
3. `validate_oss_fuzz_bundle(bundle_dir: Path, language: str) -> OssFuzzComplianceReport`:
   - Zero execution; pure static file/regex validation matching Google OSS-Fuzz PR requirements:
     - `oss_fuzz/project.yaml`: must exist, contain `homepage:`, `language:`, `main_repo:`, `sanitizers:`, `fuzzing_engines:`, `primary_contact:` (warn if `primary_contact:` missing; error if required fields missing).
     - `oss_fuzz/Dockerfile`: must exist, contain `FROM gcr.io/oss-fuzz-base/base-builder`, `COPY build.sh $SRC/`, `WORKDIR $SRC/`.
     - `oss_fuzz/build.sh`: must exist, start with `#!/bin/bash -eu` (or `#!/usr/bin/env bash`), MUST NOT hardcode `-fsanitize=` (error — OSS-Fuzz injects sanitizers via `$CFLAGS`/`$CXXFLAGS`), must reference `$OUT` (for c/cpp/python/rust/js/ts) or `compile_native_go_fuzzer` (for go), and for c/cpp must reference `$LIB_FUZZING_ENGINE`.
     - Harness entrypoint check (scan primary file in `bundle_dir`):
       - `c`: `LLVMFuzzerTestOneInput`
       - `cpp`: `extern "C"` and `LLVMFuzzerTestOneInput`
       - `python`: `atheris.Setup` and `TestOneInput`
       - `rust`: `fuzz_target!`
       - `go`: `func Fuzz` and `*testing.F`
       - `js`/`ts`: `fuzz`
   - `compliant` is `True` iff zero `severity == "error"` issues.
