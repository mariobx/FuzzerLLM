"""Source ingestion: static discovery and classification of target files."""

from fuzzer_llm.ingestion.scanner import (
    EXTENSION_TO_LANGUAGE,
    MAX_FILE_BYTES,
    SKIP_DIRS,
    SKIP_SUFFIXES,
    LanguageId,
    SourceFile,
    discover_source_files,
    is_test_path,
)

__all__ = [
    "LanguageId",
    "SourceFile",
    "EXTENSION_TO_LANGUAGE",
    "SKIP_DIRS",
    "SKIP_SUFFIXES",
    "MAX_FILE_BYTES",
    "is_test_path",
    "discover_source_files",
]