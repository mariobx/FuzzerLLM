# OSS-Fuzz JVM Conventions

## Configuration
- `language: jvm`
- `FROM gcr.io/oss-fuzz-base/base-builder-jvm`
- `sanitizers: [address]`

## Execution
Wrapper script in `$OUT/<TargetName>` launches:
`$this_dir/jazzer_driver --agent_path=$this_dir/jazzer_agent_deploy.jar --cp=... --target_class=...`

## Artifacts
- Corpus: `$OUT/<TargetName>_seed_corpus.zip`
- Dictionary: `$OUT/<TargetName>.dict`

## Note
`compile_native_go_fuzzer` is Go-only and MUST NOT be used for Kotlin.
