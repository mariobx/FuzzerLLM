"""Fuzz an async coroutine with a persistent event loop."""

import os

os.environ.setdefault("PYTHONHASHSEED", "0")

import sys

import atheris

with atheris.instrument_imports():
    import asyncio


async def normalize_tag(raw: str) -> str:
    """Return raw stripped and lowercased."""
    return raw.strip().lower()


_LOOP = asyncio.new_event_loop()


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    val = fdp.ConsumeUnicodeNoSurrogates(64)
    result = _LOOP.run_until_complete(normalize_tag(val))
    assert isinstance(result, str)
    assert result == result.strip()
    assert result == result.lower()
    assert len(result) <= len(val)


if __name__ == "__main__":
    atheris.Setup(
        sys.argv,
        TestOneInput,
        enable_python_coverage=True,
    )
    atheris.Fuzz()