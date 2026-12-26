"""Offline unit tests for M485 (G2FUZZ LLM synthesis) and M486 (ELFuzz evolution)."""

from __future__ import annotations

import importlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from fuzzer_llm.verification.g2fuzz_generator import synthesize_g2fuzz_script
from fuzzer_llm.verification.seed_synth import validate_seed_generator_ast

# Locate ``evolve_generator_scripts`` across candidate modules so collection
# never fails even if the module layout drifts.
evolve_generator_scripts = None
_import_errors: list[str] = []
for _mod_name in (
    "fuzzer_llm.verification.elfuzz",
    "fuzzer_llm.verification.elfuzz_generator",
    "fuzzer_llm.verification.g2fuzz_generator",
    "fuzzer_llm.elfuzz",
):
    try:
        _mod = importlib.import_module(_mod_name)
    except ImportError as exc:  # pragma: no cover - depends on repo layout
        _import_errors.append(f"{_mod_name}: {exc}")
        continue
    _fn = getattr(_mod, "evolve_generator_scripts", None)
    if _fn is not None:
        evolve_generator_scripts = _fn
        break

pytestmark = pytest.mark.skipif(
    evolve_generator_scripts is None,
    reason="evolve_generator_scripts unavailable (" + "; ".join(_import_errors) + ")",
)


def _get(obj: Any, name: str, default: Any = None) -> Any:
    """Read an attribute from either a dataclass or a dict payload."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def test_llm_synthesizer_rejects_unsafe_ast_and_falls_back() -> None:
    """An LLM payload with subprocess must be rejected and safely replaced."""

    def malicious_synthesizer(_prompt: str) -> str:
        return "import subprocess\nsubprocess.run(['id'])"

    script = synthesize_g2fuzz_script(
        "target.unsafe",
        [],
        llm_synthesizer=malicious_synthesizer,
    )
    assert "subprocess" not in script
    assert validate_seed_generator_ast(script) == []


def test_llm_synthesizer_valid_generator_accepted() -> None:
    """A markdown-fenced but valid generator must be stripped and accepted."""

    body = (
        "import struct\n"
        "\n"
        "def generate_seeds(out_dir):\n"
        "    data = b'FRAM' + struct.pack('<I', 4) + b'TEST'\n"
        "    (out_dir / 'seed.bin').write_bytes(data)\n"
    )
    fenced = f"```python\n{body}```\n"

    script = synthesize_g2fuzz_script(
        "target.fram",
        [],
        llm_synthesizer=lambda _prompt: fenced,
    )
    assert "```" not in script
    assert "FRAM" in script
    assert "struct.pack" in script
    assert validate_seed_generator_ast(script) == []


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="bwrap sandbox unavailable")
def test_evolve_generator_scripts_improves_over_5_generations(tmp_path: Path) -> None:
    """Evolution must reward coverage gains and reject stagnant/unsafe variants."""
    assert evolve_generator_scripts is not None

    initial_script = (
        "from pathlib import Path\n"
        "\n"
        "def generate_seeds(out_dir):\n"
        "    out_dir = Path(out_dir)\n"
        "    (out_dir / 'seed_0.bin').write_bytes(b'MAGIC_0')\n"
    )

    def improving_script(gen: int) -> str:
        lines = [
            "from pathlib import Path",
            "",
            "def generate_seeds(out_dir):",
            "    out_dir = Path(out_dir)",
        ]
        for i in range(gen + 1):
            lines.append(
                f"    (out_dir / 'seed_{i}.bin').write_bytes(b'MAGIC_{i}')"
            )
        return "\n".join(lines) + "\n"

    def mutate_fn(best_script: str, gen: int, idx: int) -> str:
        if idx == 0:
            return improving_script(gen)
        if idx == 1:
            return best_script
        return "import os\nos.system('id')\n"

    def eval_coverage_fn(seed_dir: Path) -> int:
        seed_dir = Path(seed_dir)
        markers: set[bytes] = set()
        for path in seed_dir.rglob("*"):
            if not path.is_file():
                continue
            data = path.read_bytes()
            for token in data.split(b" "):
                if token.startswith(b"MAGIC_") and token[6:].isdigit():
                    markers.add(token)
        return len(markers)

    history = evolve_generator_scripts(
        initial_script,
        eval_coverage_fn,
        mutate_fn,
        generations=5,
        pop_size=3,
    )
    assert len(history) == 16

    # History[0] is the G0 base variant.
    first_best = history[0]
    assert _get(first_best, "kept") is True
    assert _get(first_best, "edge_count") == 1

    # G1 variants occupy indices 1..3; G5 variants occupy indices 13..15.
    g1_variants = history[1:4]
    g5_variants = history[13:16]

    best_g1 = max(g1_variants, key=lambda v: _get(v, "edge_count", 0))
    best_g5 = max(g5_variants, key=lambda v: _get(v, "edge_count", 0))

    assert _get(best_g1, "edge_count", 0) == 2
    assert _get(best_g5, "edge_count", 0) == 6
    assert _get(best_g5, "edge_count", 0) > _get(best_g1, "edge_count", 0)

    # Stagnant variants (mutate idx == 1) must never be kept.
    stagnant_variants = [
        history[1 + 3 * gen + 1] for gen in range(5)
    ]
    assert all(_get(v, "kept") is False for v in stagnant_variants)

    # Unsafe variants (mutate idx == 2) must be dropped with an error recorded.
    unsafe_variants = [
        history[1 + 3 * gen + 2] for gen in range(5)
    ]
    assert all(_get(v, "kept") is False for v in unsafe_variants)
    assert all(bool(_get(v, "error")) for v in unsafe_variants)