from .base import EmittedFile, LanguageBackend, clear_registry, get_backend, list_languages, register_backend


def load_all_backends() -> list[str]:
    """Ensure every built-in language backend is imported and registered."""
    from fuzzer_llm.backends.c_cpp import CFuzzBackend, CppFuzzBackend
    from fuzzer_llm.backends.go import GoFuzzBackend
    from fuzzer_llm.backends.js_ts import JsFuzzBackend, TsFuzzBackend
    from fuzzer_llm.backends.kotlin import KotlinFuzzBackend
    from fuzzer_llm.backends.python import PythonAtherisBackend
    from fuzzer_llm.backends.rust import RustFuzzBackend
    from fuzzer_llm.backends.swift import SwiftFuzzBackend

    existing = set(list_languages())
    for backend in (
        PythonAtherisBackend(),
        CFuzzBackend(),
        CppFuzzBackend(),
        RustFuzzBackend(),
        GoFuzzBackend(),
        JsFuzzBackend(),
        TsFuzzBackend(),
        KotlinFuzzBackend(),
        SwiftFuzzBackend(),
    ):
        if backend.language not in existing:
            register_backend(backend)
    return list_languages()


__all__ = [
    "EmittedFile",
    "LanguageBackend",
    "clear_registry",
    "get_backend",
    "list_languages",
    "load_all_backends",
    "register_backend",
]
