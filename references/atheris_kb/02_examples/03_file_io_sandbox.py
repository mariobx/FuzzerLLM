"""File-IO sandbox fuzzing non-empty line counting."""

import os

os.environ.setdefault("PYTHONHASHSEED", "0")

import sys

import atheris

with atheris.instrument_imports():
    import tempfile
    from pathlib import Path


def count_nonempty_lines(path: Path) -> int:
    """Count lines with non-whitespace content in a text file."""
    count = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.strip():
                count += 1
    return count


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    blob = fdp.ConsumeBytes(512)
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "input.txt"
        try:
            target.write_bytes(blob)
            count = count_nonempty_lines(target)
        except (OSError, ValueError, UnicodeDecodeError):
            return
        assert count >= 0


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)
    atheris.Fuzz()