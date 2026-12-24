from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from fuzzer_llm.verification.corpus_summary import summarize_run_corpus
from fuzzer_llm.verification.jazzer_js_shim import install_jazzer_js_shim


def test_jazzer_js_shim_node_execution(
    tmp_path: Path,
) -> None:
    node_path = shutil.which("node")
    assert node_path is not None
    shim_index = install_jazzer_js_shim(tmp_path)
    assert shim_index.is_file()
    script = tmp_path / "run.js"
    script.write_text(
        "const { FuzzedDataProvider } = require('@jazzer.js/core');\n"
        "const buf = Buffer.from([0xff,0xff,0xff,0xff,0x41,0x42,0x43,0x44,0x01]);\n"
        "const j = new FuzzedDataProvider(buf);\n"
        "const p = j.consumeProbabilityFloat();\n"
        "if (!(p >= 0 && p < 1)) throw new Error('probability out of range: ' + p);\n"
        "const i = j.consumeIntegralInRange(1, 10);\n"
        "if (!(i >= 1 && i <= 10)) throw new Error('integral out of range: ' + i);\n"
        "const s = j.consumeString(4);\n"
        "if (typeof s !== 'string') throw new Error('consumeString not string');\n"
        "const v = j.pickValue(['a','b']);\n"
        "if (v !== 'a' && v !== 'b') throw new Error('pickValue invalid: ' + v);\n"
        "console.log('OK');\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [node_path, script.as_posix()],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


def test_summarize_run_corpus_flags(
    tmp_path: Path,
) -> None:
    (tmp_path / "low" / "seeds").mkdir(parents=True, exist_ok=True)
    (tmp_path / "good" / "seeds").mkdir(parents=True, exist_ok=True)
    for name in ("a", "b"):
        (tmp_path / "low" / "seeds" / name).write_bytes(b"aaaa")
        (tmp_path / "good" / "seeds" / name).write_bytes(bytes(range(128)))
        (tmp_path / "good" / "seeds" / name).write_bytes(bytes(range(128, 256)))
    summary = summarize_run_corpus(tmp_path)
    assert summary.bundles_scanned == 2
    assert summary.total_seeds == 4
    assert summary.total_unique == 2
    assert summary.low_diversity_bundles == ["low"]
    assert summary.high_duplicate_bundles == ["good", "low"]
