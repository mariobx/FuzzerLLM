# M73 — Kotlin & Swift Multi-Language Fixtures

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes workers

## Files
1. `tests/fixtures/multilang/kotlin/UrlParser.kt` — small pure-Kotlin URL/key-value parser object with `parseKeyValues(input: String): Map<String, String>` and a `Test` file `UrlParserTest.kt` calling it.
2. `tests/fixtures/multilang/swift/IniParser.swift` — small pure-Swift INI line parser struct with `parseIni(data: Data) -> [String: String]` and a `IniParserTests.swift` calling it.

## Verification
- `python3 -c "from pathlib import Path; from fuzzer_llm.ingestion.scanner import discover_source_files; from fuzzer_llm.ingestion.ckg_builder import build_ckg; p=Path('tests/fixtures/multilang'); fs=discover_source_files(p, ['kotlin','swift']); g=build_ckg(p, fs); assert any(s.language=='kotlin' for s in g.symbols.values()); assert any(s.language=='swift' for s in g.symbols.values()); print(len(g.symbols))"`
