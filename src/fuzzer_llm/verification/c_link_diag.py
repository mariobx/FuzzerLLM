from __future__ import annotations

import re
from dataclasses import dataclass, field

_SYMBOL_TO_FLAG: dict[str, str] = {
    "pow": "-lm",
    "sqrt": "-lm",
    "log": "-lm",
    "exp": "-lm",
    "sin": "-lm",
    "cos": "-lm",
    "floor": "-lm",
    "ceil": "-lm",
    "fabs": "-lm",
    "fmod": "-lm",
    "isnan": "-lm",
    "isinf": "-lm",
    "pthread_create": "-lpthread",
    "pthread_mutex_lock": "-lpthread",
    "pthread_join": "-lpthread",
    "sem_init": "-lpthread",
    "inflate": "-lz",
    "deflate": "-lz",
    "crc32": "-lz",
    "adler32": "-lz",
    "zlibVersion": "-lz",
    "dlopen": "-ldl",
    "dlsym": "-ldl",
    "dlclose": "-ldl",
}

_UNDEFINED_RE = re.compile(r"undefined reference to `([^']+)'")
_DUPLICATE_RE = re.compile(r"multiple definition of `([^']+)'")


@dataclass(frozen=True)
class LinkDiagnosis:
    missing_libs: list[str] = field(default_factory=list)
    undefined_symbols: list[str] = field(default_factory=list)
    duplicate_symbols: list[str] = field(default_factory=list)


def diagnose_link_error(stderr: str) -> LinkDiagnosis:
    undefined_symbols = sorted(set(_UNDEFINED_RE.findall(stderr)))
    duplicate_symbols = sorted(set(_DUPLICATE_RE.findall(stderr)))

    missing_libs: set[str] = set()
    for symbol in undefined_symbols:
        flag = _SYMBOL_TO_FLAG.get(symbol)
        if flag is not None:
            missing_libs.add(flag)

    return LinkDiagnosis(
        missing_libs=sorted(missing_libs),
        undefined_symbols=undefined_symbols,
        duplicate_symbols=duplicate_symbols,
    )
