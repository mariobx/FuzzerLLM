from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from fuzzer_llm.ir.harness_spec import HarnessSpec, LanguageId
from fuzzer_llm.ir.static_checks import StaticAuditReport


@dataclass(frozen=True)
class EmittedFile:
    rel_path: str
    content: str
    executable: bool = False


@runtime_checkable
class LanguageBackend(Protocol):
    language: LanguageId
    supported_engines: tuple[str, ...]
    default_engine: str
    kb_subdir: str
    allowed_api_methods: frozenset[str]

    def doctor_checks(self) -> list[dict[str, str]]: ...
    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport: ...
    def emit_files(
        self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
    ) -> list[EmittedFile]: ...
    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted_files: list[EmittedFile],
        bundle_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport: ...


_REGISTRY: dict[LanguageId, LanguageBackend] = {}


def register_backend(backend: LanguageBackend) -> None:
    """Register a language backend under its :attr:`LanguageBackend.language`."""
    _REGISTRY[backend.language] = backend


def get_backend(language: LanguageId) -> LanguageBackend:
    """Return the registered backend for ``language``.

    Raises ``KeyError`` with a clear message when no backend is registered
    for that language.
    """
    if language not in _REGISTRY:
        raise KeyError(
            f"no backend registered for language {language!r}; "
            f"available languages: {list(_REGISTRY)}"
        )
    return _REGISTRY[language]


def list_languages() -> list[LanguageId]:
    """Return the registered backends' languages, sorted."""
    return sorted(_REGISTRY.keys())


def clear_registry() -> None:
    """Remove all registered backends. Helper for tests."""
    _REGISTRY.clear()
