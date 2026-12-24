"""Fuzz a header parser with a deterministic custom mutator."""

import os

os.environ.setdefault("PYTHONHASHSEED", "0")

import sys

import atheris


def parse_header(data: bytes) -> tuple[str, bytes]:
    """Split leading NUL-separated name from the rest."""
    idx = data.find(b"\x00")
    if idx < 0:
        return data.decode("utf-8", errors="replace"), b""
    return data[:idx].decode("utf-8", errors="replace"), data[idx + 1 :]


def CustomMutator(data: bytes, max_size: int, seed: int) -> bytes:
    """Deterministically mutate data using seed, clamped to max_size."""
    if max_size <= 0:
        return b""
    if not data:
        data = b"\x00"
    mutated = bytearray(data[:max_size])
    step = seed % 256 or 1
    for i in range(len(mutated)):
        mutated[i] = (mutated[i] + step + i) & 0xFF
    result = bytes(mutated)[:max_size]
    if seed % 3 == 0:
        extra = atheris.Mutate(bytes(mutated), max_size)
        result = (result + extra)[:max_size]
    return result


with atheris.instrument_imports():
    import struct


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    data = fdp.ConsumeBytes(fdp.remaining_bytes())
    name, rest = parse_header(data)
    assert isinstance(name, str)
    assert isinstance(rest, bytes)
    idx = data.find(b"\x00")
    if idx < 0:
        assert rest == b""
    else:
        assert rest == data[idx + 1 :]
    if len(rest) >= 2:
        (length,) = struct.unpack(">H", rest[:2])
        assert length == int.from_bytes(rest[:2], "big")


if __name__ == "__main__":
    atheris.Setup(
        sys.argv,
        TestOneInput,
        custom_mutator=CustomMutator,
        enable_python_coverage=True,
    )
    atheris.Fuzz()