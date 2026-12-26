"""Wave S M694: Multi-Language Sanitizer and Instrumentation Compiler Flag Recipe Generator."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from fuzzer_llm.target_ingestion.build_system_detector import (
    detect_all_build_systems,
)

_BWRAP_PREFIX = (
    "bwrap",
    "--unshare-all",
    "--unshare-net",
    "--die-with-parent",
    "--ro-bind",
    "/usr",
    "/usr",
    "--dev",
    "/dev",
    "--proc",
    "/proc",
    "--tmpfs",
    "/tmp",
)


@dataclass(frozen=True)
class InstrumentationRecipe:
    """Immutable instrumentation recipe for one ecosystem."""

    ecosystem: str
    language: str
    engine: str
    sanitizers: tuple[str, ...]
    compiler_flags: tuple[str, ...]
    env_vars: dict[str, str]
    bwrap_build_cmd: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialize to a plain dictionary."""
        return {
            "ecosystem": self.ecosystem,
            "language": self.language,
            "engine": self.engine,
            "sanitizers": list(self.sanitizers),
            "compiler_flags": list(self.compiler_flags),
            "env_vars": dict(self.env_vars),
            "bwrap_build_cmd": list(self.bwrap_build_cmd),
        }


def _cmd(inner: tuple[str, ...]) -> tuple[str, ...]:
    return _BWRAP_PREFIX + inner


_CC_SANITIZERS = ("fuzzer", "address", "undefined")
_CC_FLAGS = (
    "-fsanitize=fuzzer,address,undefined",
    "-fno-omit-frame-pointer",
    "-g",
    "-O1",
)

_RECIPES: dict[str, InstrumentationRecipe] = {
    "c_cpp_libfuzzer": InstrumentationRecipe(
        ecosystem="c_cpp_libfuzzer",
        language="c_cpp",
        engine="libfuzzer",
        sanitizers=_CC_SANITIZERS,
        compiler_flags=_CC_FLAGS,
        env_vars={
            "CC": "clang",
            "CXX": "clang++",
            "ASAN_OPTIONS": "detect_leaks=0",
            "UBSAN_OPTIONS": "print_stacktrace=1",
        },
        bwrap_build_cmd=_cmd(("clang", "-fsanitize=fuzzer", "-o", "fuzzer", "fuzz.c")),
    ),
    "c_cpp_aflpp": InstrumentationRecipe(
        ecosystem="c_cpp_aflpp",
        language="c_cpp",
        engine="aflpp",
        sanitizers=("address", "undefined"),
        compiler_flags=(
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-g",
            "-O1",
        ),
        env_vars={
            "CC": "afl-clang-fast",
            "CXX": "afl-clang-fast++",
            "AFL_USE_ASAN": "1",
            "ASAN_OPTIONS": "detect_leaks=0",
        },
        bwrap_build_cmd=_cmd(("afl-clang-fast", "-o", "fuzzer", "fuzz.c")),
    ),
    "rust_cargo_fuzz": InstrumentationRecipe(
        ecosystem="rust_cargo_fuzz",
        language="rust",
        engine="cargo-fuzz",
        sanitizers=("address",),
        compiler_flags=("-Zsanitizer=address", "-Cdebuginfo=2"),
        env_vars={
            "RUSTFLAGS": "-Zsanitizer=address",
            "RUSTUP_TOOLCHAIN": "nightly",
        },
        bwrap_build_cmd=_cmd(("cargo", "fuzz", "build", "--offline")),
    ),
    "python_atheris": InstrumentationRecipe(
        ecosystem="python_atheris",
        language="python",
        engine="atheris",
        sanitizers=("address",),
        compiler_flags=("-fsanitize=address", "-g", "-O1"),
        env_vars={
            "PYTHONFAULTHANDLER": "1",
            "ASAN_OPTIONS": "detect_leaks=0",
        },
        bwrap_build_cmd=_cmd(
            ("python3", "-m", "pip", "install", "--no-index", "atheris")
        ),
    ),
    "go_native_fuzz": InstrumentationRecipe(
        ecosystem="go_native_fuzz",
        language="go",
        engine="go-fuzz",
        sanitizers=("race",),
        compiler_flags=("-race", "-cover"),
        env_vars={
            "GOFLAGS": "-mod=mod",
            "GOPROXY": "off",
        },
        bwrap_build_cmd=_cmd(("go", "test", "-fuzz=Fuzz", "-fuzztime=60s")),
    ),
}

_LANG_TO_ECOSYSTEM: dict[str, str] = {
    "c_cpp": "c_cpp_libfuzzer",
    "c": "c_cpp_libfuzzer",
    "cpp": "c_cpp_libfuzzer",
    "c++": "c_cpp_libfuzzer",
    "rust": "rust_cargo_fuzz",
    "python": "python_atheris",
    "go": "go_native_fuzz",
}

_ENGINE_TO_ECOSYSTEM: dict[str, str] = {
    "libfuzzer": "c_cpp_libfuzzer",
    "aflpp": "c_cpp_aflpp",
    "afl++": "c_cpp_aflpp",
    "cargo-fuzz": "rust_cargo_fuzz",
    "cargo_fuzz": "rust_cargo_fuzz",
    "atheris": "python_atheris",
    "go-fuzz": "go_native_fuzz",
    "go_native_fuzz": "go_native_fuzz",
}

_DEFAULT_ECOSYSTEM = "c_cpp_libfuzzer"


def get_recipe_for_language(language: str, *, engine: str = "auto") -> InstrumentationRecipe:
    """Return the instrumentation recipe for *language* and optional *engine*."""
    norm_lang = language.strip().lower()
    norm_engine = engine.strip().lower()

    if norm_engine and norm_engine != "auto":
        eco = _ENGINE_TO_ECOSYSTEM.get(norm_engine)
        if eco is not None and _RECIPES[eco].language == _LANG_TO_ECOSYSTEM.get(
            norm_lang, eco
        ) or eco is not None and norm_lang in _LANG_ALIASES.get(eco, ()):
            return _RECIPES[eco]
        if eco is not None:
            return _RECIPES[eco]

    eco = _LANG_TO_ECOSYSTEM.get(norm_lang, _DEFAULT_ECOSYSTEM)
    return _RECIPES[eco]


_LANG_ALIASES: dict[str, tuple[str, ...]] = {
    "c_cpp_libfuzzer": ("c_cpp", "c", "cpp", "c++"),
    "c_cpp_aflpp": ("c_cpp", "c", "cpp", "c++"),
    "rust_cargo_fuzz": ("rust",),
    "python_atheris": ("python",),
    "go_native_fuzz": ("go",),
}


def generate_repo_build_recipes(repo_dir: Path) -> list[InstrumentationRecipe]:
    """Generate instrumentation recipes for every build system in *repo_dir*."""
    specs = detect_all_build_systems(repo_dir)
    recipes: list[InstrumentationRecipe] = []
    seen: set[str] = set()

    for spec in specs:
        edition_eco = _LANG_TO_ECOSYSTEM.get(spec.language)
        if edition_eco is None:
            continue
        if edition_eco in seen:
            continue
        seen.add(edition_eco)
        recipes.append(_RECIPES[edition_eco])

    return recipes