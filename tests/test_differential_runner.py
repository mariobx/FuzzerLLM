"""M263 unit + LIVE C `bwrap` differential oracle proof."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.oracles.differential_runner import (
    ExecutionOutcome,
    compare_outcomes,
    run_differential_campaign,
)


def _mk_outcome(
    exit_code: int = 0,
    stdout_sha256: str = "0" * 64,
    stdout_preview: str = "",
    stderr_preview: str = "",
    timed_out: bool = False,
    elapsed_ms: float = 0.0,
) -> ExecutionOutcome:
    return ExecutionOutcome(
        exit_code=exit_code,
        stdout_sha256=stdout_sha256,
        stdout_preview=stdout_preview,
        stderr_preview=stderr_preview,
        timed_out=timed_out,
        elapsed_ms=elapsed_ms,
    )


def test_compare_outcomes_classifies_all_divergence_kinds() -> None:
    # Identical outcomes -> None
    a = _mk_outcome()
    b = _mk_outcome()
    assert compare_outcomes("seed.bin", 10, a, b) is None

    # timeout_asymmetry
    left = _mk_outcome(timed_out=True)
    right = _mk_outcome(timed_out=False)
    finding = compare_outcomes("seed.bin", 10, left, right)
    assert finding is not None
    assert finding.kind == "timeout_asymmetry"

    # crash_asymmetry
    left = _mk_outcome(exit_code=139)
    right = _mk_outcome(exit_code=0)
    finding = compare_outcomes("seed.bin", 10, left, right)
    assert finding is not None
    assert finding.kind == "crash_asymmetry"

    # exit_code_mismatch
    left = _mk_outcome(exit_code=1)
    right = _mk_outcome(exit_code=2)
    finding = compare_outcomes("seed.bin", 10, left, right)
    assert finding is not None
    assert finding.kind == "exit_code_mismatch"

    # stdout_mismatch
    left = _mk_outcome(stdout_sha256="a" * 64)
    right = _mk_outcome(stdout_sha256="b" * 64)
    finding = compare_outcomes("seed.bin", 10, left, right)
    assert finding is not None
    assert finding.kind == "stdout_mismatch"


def test_run_differential_campaign_refuses_without_danger_flag(tmp_path: Path) -> None:
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.write_bytes(b"")
    b.write_bytes(b"")
    with pytest.raises(PermissionError):
        run_differential_campaign(a, b, tmp_path, dangerously_execute_created_code=False)


def test_live_differential_c_binaries_in_bwrap(tmp_path: Path) -> None:
    if shutil.which("clang") is None or shutil.which("bwrap") is None:
        pytest.skip("clang or bwrap not available")

    ref_c = tmp_path / "ref.c"
    cand_c = tmp_path / "cand.c"
    ref_bin = tmp_path / "ref"
    cand_bin = tmp_path / "cand"

    ref_c.write_text(
        "#include <stdio.h>\n"
        "int main(void){int c;long s=0;while((c=fgetc(stdin))!=EOF)s+=c;printf(\"%ld\\n\",s%256);return 0;}\n"
    )
    cand_c.write_text(
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "int main(void){char buf[65536];size_t n=fread(buf,1,sizeof(buf),stdin);int c;long s=0;size_t i;\n"
        "for(i=0;i<n;i++){c=(unsigned char)buf[i];s+=c;}\n"
        "if(n>=4&&memcmp(buf,\"DIFF\",4)==0){printf(\"MISMATCH\\n\");return 0;}\n"
        "if(n>=4&&memcmp(buf,\"EXIT\",4)==0){return 2;}\n"
        "printf(\"%ld\\n\",s%256);return 0;}\n"
    )

    subprocess.run(["clang", "-o", str(ref_bin), str(ref_c)], check=True, capture_output=True)
    subprocess.run(["clang", "-o", str(cand_bin), str(cand_c)], check=True, capture_output=True)

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "hello").write_bytes(b"hello")
    (corpus / "world").write_bytes(b"world")
    (corpus / "diff_seed").write_bytes(b"DIFF_123")
    (corpus / "exit_seed").write_bytes(b"EXIT_123")

    report = run_differential_campaign(
        ref_bin, cand_bin, corpus, dangerously_execute_created_code=True
    )

    assert report.seeds_tested == 4
    assert report.agreements == 2
    assert len(report.divergences) == 2

    kinds = {d.kind for d in report.divergences}
    assert "stdout_mismatch" in kinds
    assert "exit_code_mismatch" in kinds

    json.dumps(report.to_dict())
    assert "stdout_mismatch" in report.to_markdown()


def test_empty_corpus_differential_safe(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.write_bytes(b"")
    b.write_bytes(b"")
    report = run_differential_campaign(
        a, b, corpus, dangerously_execute_created_code=True
    )
    assert report.seeds_tested == 0
    assert report.divergences == []
