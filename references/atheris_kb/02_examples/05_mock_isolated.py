"""Fuzz a target that calls a mocked remote fetch."""

import os

os.environ.setdefault("PYTHONHASHSEED", "0")

import sys

import atheris

with atheris.instrument_imports():
    import unittest.mock


def fetch_remote_value(key: str) -> str:
    """Pretend network fetch; unmocked it fails."""
    raise RuntimeError("network disabled")


def load_normalized(key: str) -> str:
    """Fetch key and return it trimmed, lowercased, with _ replaced by -."""
    raw = fetch_remote_value(key)
    return raw.strip().lower().replace("_", "-")


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    key = fdp.ConsumeString(16)
    stub = fdp.ConsumeUnicodeNoSurrogates(32)
    expected = stub.strip().lower().replace("_", "-")
    with unittest.mock.patch(
        f"{__name__}.fetch_remote_value", return_value=stub
    ):
        result = load_normalized(key)
    assert isinstance(result, str)
    assert result == expected
    assert result == result.strip()


if __name__ == "__main__":
    atheris.Setup(
        sys.argv,
        TestOneInput,
        enable_python_coverage=True,
    )
    atheris.Fuzz()