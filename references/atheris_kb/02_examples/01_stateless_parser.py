"""Stateless key/value parser fuzzed round-trip."""

import os

os.environ.setdefault("PYTHONHASHSEED", "0")

import sys

import atheris

with atheris.instrument_imports():
    import re


def parse_kv(text: str) -> dict[str, str]:
    """Parse 'key=value' or 'key:value' lines into a dict."""
    out: dict[str, str] = {}
    for line in text.split("\n"):
        line = line.strip()
        if not line:
            continue
        parts = re.split(r"[=:]", line, maxsplit=1)
        if len(parts) != 2:
            raise ValueError("malformed line")
        key, value = parts[0].strip(), parts[1].strip()
        if not key:
            raise ValueError("empty key")
        out[key] = value
    return out


def format_kv(d: dict[str, str]) -> str:
    """Format a dict back into 'key=value' lines."""
    return "\n".join(f"{k}={v}" for k, v in sorted(d.items()))


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    text = fdp.ConsumeUnicodeNoSurrogates(256)
    try:
        parsed = parse_kv(text)
    except ValueError:
        return
    try:
        reparsed = parse_kv(format_kv(parsed))
    except ValueError:
        return
    for key in reparsed:
        assert "=" not in key and "\n" not in key


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)
    atheris.Fuzz()