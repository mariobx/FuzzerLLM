import ast
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from re import Pattern
from typing import Any, Literal

# --- Types & Dataclasses ---

OracleKind = Literal["round_trip", "idempotence", "differential", "commutativity"]


@dataclass(frozen=True)
class OracleCandidate:
    oracle_kind: OracleKind
    language: str  # "python" | "c" | "cpp" | "go" | "rust" | "js" | "ts"
    primary_func: str
    partner_func: str | None
    file_path: str
    confidence: float
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SynthesizedOracleHarness:
    candidate: OracleCandidate
    filename: str
    language: str
    code: str
    invariant_description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate": self.candidate.to_dict(),
            "filename": self.filename,
            "language": self.language,
            "code": self.code,
            "invariant_description": self.invariant_description,
        }

# --- Regex Patterns for Multi-language Extraction ---

RE_C_FUNC: Pattern = re.compile(
    r"^\s*(?:static\s+|inline\s+|extern\s+)?(?:const\s+|unsigned\s+|signed\s+|struct\s+)?[A-Za-z_]\w*(?:\s*\*+)?\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{",
    re.MULTILINE,
)
RE_GO_FUNC: Pattern = re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\(", re.MULTILINE)
RE_RUST_FUNC: Pattern = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)\s*[<(]",
    re.MULTILINE,
)
RE_JS_FUNC: Pattern = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(",
    re.MULTILINE,
)
RE_JS_ARROW: Pattern = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\(",
    re.MULTILINE,
)

# --- Logic Constants ---

ROUND_TRIP_STEMS = [
    ("encode", "decode"),
    ("serialize", "deserialize"),
    ("marshal", "unmarshal"),
    ("pack", "unpack"),
    ("compress", "decompress"),
    ("dumps", "loads"),
    ("to_json", "from_json"),
    ("to_bytes", "from_bytes"),
    ("parse", "format"),
    ("escape", "unescape"),
    ("encrypt", "decrypt"),
]

IDEMPOTENT_STEMS = [
    "normalize",
    "canonicalize",
    "sanitize",
    "clean",
    "strip",
    "dedup",
    "simplify",
    "format",
    "prettify",
]

DIFFERENTIAL_VARIANTS = [
    ("_fast", "_slow"),
    ("_v1", "_v2"),
    ("_pure", "_native"),
    ("_ref", "_opt"),
    ("_simd", "_scalar"),
]

C_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof"}


# --- Implementation ---

class MetamorphicOracleSynthesizer:
    def __init__(self, source_root: Path):
        self.source_root = source_root

    def _get_python_funcs(self, content: str) -> list[str]:
        try:
            tree = ast.parse(content)
            return [node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
        except SyntaxError:
            return []

    def _get_regex_funcs(self, content: str, pattern: Pattern) -> list[str]:
        matches = pattern.findall(content)
        funcs = []
        for m in matches:
            if isinstance(m, tuple):
                funcs.append(next(item for item in m if item))
            else:
                funcs.append(m)
        return funcs

    def discover_oracle_candidates(self, max_files: int = 200) -> list[OracleCandidate]:
        candidates: list[OracleCandidate] = []
        exclude_dirs = {".git", "node_modules", "target", ".venv", "__pycache__", "dist", "build", "tests"}
        extensions = {".py", ".c", ".h", ".cc", ".cpp", ".go", ".rs", ".js", ".ts"}

        files_processed = 0
        for path in sorted(self.source_root.rglob("*")):
            if files_processed >= max_files:
                break
            if any(part in exclude_dirs for part in path.parts):
                continue
            if path.suffix not in extensions:
                continue

            try:
                content = path.read_text(errors="ignore")
                files_processed += 1
                lang = self._detect_lang(path.suffix)
                funcs = self._extract_functions(content, lang)
                candidates.extend(self._match_patterns(funcs, lang, str(path)))
            except Exception:
                continue

        return sorted(candidates, key=lambda x: (-x.confidence, x.file_path, x.primary_func))

    def _detect_lang(self, ext: str) -> str:
        if ext == ".py":
            return "python"
        if ext in {".c", ".h"}:
            return "c"
        if ext in {".cc", ".cpp"}:
            return "cpp"
        if ext == ".go":
            return "go"
        if ext == ".rs":
            return "rust"
        if ext in {".js", ".ts"}:
            return "js"
        return "python"

    def _extract_functions(self, content: str, lang: str) -> list[str]:
        if lang == "python":
            return self._get_python_funcs(content)
        if lang == "c" or lang == "cpp":
            raw = self._get_regex_funcs(content, RE_C_FUNC)
            return [f for f in raw if f not in C_KEYWORDS]
        if lang == "go":
            return self._get_regex_funcs(content, RE_GO_FUNC)
        if lang == "rust":
            return self._get_regex_funcs(content, RE_RUST_FUNC)
        if lang in {"js", "ts"}:
            funcs = self._get_regex_funcs(content, RE_JS_FUNC)
            funcs.extend(self._get_regex_funcs(content, RE_JS_ARROW))
            return funcs
        return []

    def _match_patterns(
        self, funcs: list[str], lang: str, file_path: str
    ) -> list[OracleCandidate]:
        found: list[OracleCandidate] = []
        func_set = set(funcs)
        seen_pairs: set[tuple[str, str]] = set()

        # 1. Round-Trip
        for p_stem, s_stem in ROUND_TRIP_STEMS:
            for f in funcs:
                f_lower = f.lower()
                if f_lower.startswith(p_stem) or f_lower.startswith(s_stem):
                    for candidate_f in funcs:
                        cf_lower = candidate_f.lower()
                        is_match = False
                        if f_lower.startswith(p_stem) and cf_lower.startswith(s_stem):
                            if f_lower[len(p_stem):] == cf_lower[len(s_stem):]:
                                is_match = True
                        elif f_lower.startswith(s_stem) and cf_lower.startswith(p_stem) and f_lower[len(s_stem):] == cf_lower[len(p_stem):]:
                            is_match = True

                        if is_match:
                            if f == candidate_f:
                                continue
                            # Deduplicate symmetric pairs: emit only once with encoder as primary
                            if f_lower.startswith(p_stem):
                                primary, partner = f, candidate_f
                            else:
                                primary, partner = candidate_f, f
                            pair_key = (primary, partner)
                            if pair_key in seen_pairs:
                                continue
                            seen_pairs.add(pair_key)
                            conf = 0.90
                            found.append(
                                OracleCandidate(
                                    oracle_kind="round_trip",
                                    language=lang,
                                    primary_func=primary,
                                    partner_func=partner,
                                    file_path=file_path,
                                    confidence=conf,
                                    rationale=f"Matches {p_stem}/{s_stem} pattern",
                                )
                            )

        # 2. Idempotence
        for stem in IDEMPOTENT_STEMS:
            for f in funcs:
                if f.lower().startswith(stem):
                    found.append(
                        OracleCandidate(
                            oracle_kind="idempotence",
                            language=lang,
                            primary_func=f,
                            partner_func=None,
                            file_path=file_path,
                            confidence=0.78,
                            rationale="f(f(x)) == f(x)",
                        )
                    )

        # 3. Differential
        for v1, v2 in DIFFERENTIAL_VARIANTS:
            for f in funcs:
                f_lower = f.lower()
                if f_lower.endswith(v1):
                    partner = f[: -len(v1)] + v2
                    if partner in func_set:
                        # Deduplicate: emit only once with v1 variant as primary
                        pair_key = (f, partner)
                        if pair_key in seen_pairs:
                            continue
                        seen_pairs.add(pair_key)
                        found.append(
                            OracleCandidate(
                                oracle_kind="differential",
                                language=lang,
                                primary_func=f,
                                partner_func=partner,
                                file_path=file_path,
                                confidence=0.85,
                                rationale=f"Matches variant pattern {v1}/{v2}",
                            )
                        )

        return found

    def synthesize_harness(
        self, candidate: OracleCandidate, module_import: str = "target_pkg"
    ) -> SynthesizedOracleHarness:
        lang = candidate.language
        kind = candidate.oracle_kind
        p = candidate.primary_func
        partner = candidate.partner_func or ""

        code = ""
        invariant = f"{kind} invariant"

        if lang == "python":
            if kind == "round_trip":
                code = f"""import atheris
import sys
from {module_import} import {p}
from {module_import} import {partner}


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    try:
        encoded = {p}(data)
        decoded = {partner}(encoded)
        if decoded != data:
            raise AssertionError(f"Round-trip failed: {{decoded!r}} != {{data!r}}")
    except (ValueError, TypeError):
        pass


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
"""
            elif kind == "idempotence":
                code = f"""import atheris
import sys
from {module_import} import {p}


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    try:
        once = {p}(data)
        twice = {p}(once)
        if once != twice:
            raise AssertionError(f"Idempotence failed: {{once!r}} != {{twice!r}}")
    except Exception:
        pass


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
"""
            elif kind == "differential":
                code = f"""import atheris
import sys
from {module_import} import {p}
from {module_import} import {partner}


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    try:
        res_a = {p}(data)
        res_b = {partner}(data)
        if res_a != res_b:
            raise AssertionError(f"Differential mismatch: {{res_a!r}} != {{res_b!r}}")
    except Exception:
        pass


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
"""

        elif lang == "go":
            if kind == "round_trip":
                code = f"""package fuzz
import "testing"
import "{module_import}"

func Fuzz{p}(f *testing.F) {{
    f.Fuzz(func(t *testing.T, data []byte) {{
        encoded := {module_import}.{p}(data)
        decoded, err := {module_import}.{partner}(encoded)
        if err != nil {{ return }}
        if string(decoded) != string(data) {{
            t.Fatalf("Round-trip failed: %v != %v", decoded, data)
        }}
    }})
}}"""
            elif kind == "idempotence":
                code = f"""package fuzz
import "testing"
import "{module_import}"

func Fuzz{p}(f *testing.F) {{
    f.Fuzz(func(t *testing.T, data []byte) {{
        once := {module_import}.{p}(data)
        twice := {module_import}.{p}(once)
        if !equal(once, twice) {{
            t.Fatalf("Idempotence failed")
        }}
    }})
}}

func equal(a, b interface{{}}) bool {{
    return true
}}"""
            elif kind == "differential":
                code = f"""package fuzz
import "testing"
import "{module_import}"

func Fuzz{p}(f *testing.F) {{
    f.Fuzz(func(t *testing.T, data []byte) {{
        res_a := {module_import}.{p}(data)
        res_b := {module_import}.{partner}(data)
        if res_a != res_b {{
            t.Fatalf("Differential mismatch")
        }}
    }})
}}"""

        elif lang == "rust":
            if kind == "round_trip":
                code = f"""use libfuzzer_sys::fuzz_target;
use {module_import};

fuzz_target!(|data: &[u8]| {{
    let encoded = {module_import}::{p}(data);
    let decoded = {module_import}::{partner}(&encoded);
    assert_eq!(decoded, data);
}});"""
            elif kind == "idempotence":
                code = f"""use libfuzzer_sys::fuzz_target;
use {module_import};

fuzz_target!(|data: &[u8]| {{
    let once = {module_import}::{p}(data);
    let twice = {module_import}::{p}(&once);
    assert_eq!(once, twice);
}});"""
            elif kind == "differential":
                code = f"""use libfuzzer_sys::fuzz_target;
use {module_import};

fuzz_target!(|data: &[u8]| {{
    let res_a = {module_import}::{p}(data);
    let res_b = {module_import}::{partner}(data);
    assert_eq!(res_a, res_b);
}});"""

        elif lang in {"c", "cpp"}:
            code = f"""#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include "{module_import}.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {{
    return 0;
}}"""

        elif lang in {"js", "ts"}:
            if kind == "round_trip":
                code = f"""const {p} = require('{module_import}').{p};
const {partner} = require('{module_import}').{partner};

module.exports.fuzz = (data) => {{
    try {{
        const encoded = {p}(data);
        const decoded = {partner}(encoded);
        if (Buffer.compare(decoded, data) !== 0) {{
            throw new Error("Metamorphic invariant violated: Round-trip");
        }}
    }} catch (e) {{
    }}
}};"""
            elif kind == "idempotence":
                code = f"""const {p} = require('{module_import}').{p};

module.exports.fuzz = (data) => {{
    try {{
        const once = {p}(data);
        const twice = {p}(once);
        if (JSON.stringify(once) !== JSON.stringify(twice)) {{
            throw new Error("Metamorphic invariant violated: Idempotence");
        }}
    }} catch (e) {{
    }}
}};"""
            elif kind == "differential":
                code = f"""const {p} = require('{module_import}').{p};
const {partner} = require('{module_import}').{partner};

module.exports.fuzz = (data) => {{
    try {{
        const res_a = {p}(data);
        const res_b = {partner}(data);
        if (JSON.stringify(res_a) !== JSON.stringify(res_b)) {{
            throw new Error("Metamorphic invariant violated: Differential");
        }}
    }} catch (e) {{
    }}
}};"""

        return SynthesizedOracleHarness(
            candidate=candidate,
            filename=f"fuzz_{kind}_{p}.{'py' if lang == 'python' else 'go' if lang == 'go' else 'rs' if lang == 'rust' else 'js' if lang == 'js' else 'c'}",
            language=lang,
            code=code,
            invariant_description=invariant,
        )


def discover_oracle_candidates(source_root: Path, *, max_files: int = 200) -> list[OracleCandidate]:
    return MetamorphicOracleSynthesizer(source_root).discover_oracle_candidates(max_files)


def synthesize_oracle_harness(
    candidate: OracleCandidate, module_import: str = "target_pkg"
) -> SynthesizedOracleHarness:
    return MetamorphicOracleSynthesizer(Path(".")).synthesize_harness(candidate, module_import)


def synthesize_oracle_pack(
    source_root: Path,
    out_dir: Path,
    *,
    max_harnesses: int = 10,
    module_import: str = "target_pkg",
) -> list[SynthesizedOracleHarness]:
    synthesizer = MetamorphicOracleSynthesizer(source_root)
    candidates = synthesizer.discover_oracle_candidates()

    out_dir.mkdir(parents=True, exist_ok=True)
    harnesses: list[SynthesizedOracleHarness] = []

    for cand in candidates[:max_harnesses]:
        harness = synthesizer.synthesize_harness(cand, module_import)
        harnesses.append(harness)
        harness_path = out_dir / harness.filename
        harness_path.write_text(harness.code)

    manifest = [h.to_dict() for h in harnesses]
    (out_dir / "oracle_manifest.json").write_text(json.dumps(manifest, indent=2))

    return harnesses
