"""M258 FUTURE Bug-Pattern Transfer Tests."""

import json
from pathlib import Path

from fuzzer_llm.ingestion.bug_pattern_transfer import (
    BUILTIN_ARCHETYPES,
    export_transfer_seeds,
    scan_and_transfer_patterns,
)


def test_builtin_archetype_complete_and_serializable() -> None:
    assert len(BUILTIN_ARCHETYPES) >= 10
    ids = [a.archetype_id for a in BUILTIN_ARCHETYPES]
    assert len(set(ids)) == len(ids)
    for a in BUILTIN_ARCHETYPES:
        assert a.seed_payloads
        json.dumps(a.to_dict())


def test_scan_multilang_project_and_export_transfer_seeds(tmp_path: Path) -> None:
    (tmp_path / "parser.c").write_text(
        "void f(char *d, const char *s, int n) {\n"
        "    strcpy(d, s);\n"
        "    char *p = malloc(n);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "loader.py").write_text(
        "import json, tarfile, re\n"
        "data = json.loads(raw)\n"
        "tf = tarfile.open('a.tar')\n"
        "rx = re.compile(r'x')\n",
        encoding="utf-8",
    )
    (tmp_path / "utf.rs").write_text(
        "fn f(b: &[u8]) -> String {\n"
        "    let s = std::str::from_utf8(b).unwrap();\n"
        "    let n = u32::from_be_bytes([0, 0, 0, 1]);\n"
        "    s\n"
        "}\n",
        encoding="utf-8",
    )
    report = scan_and_transfer_patterns(tmp_path)
    assert report.files_scanned == 3
    assert len(report.matches) >= 5
    assert len(report.archetypes_triggered) >= 4
    json.dumps(report.to_dict())
    md = report.to_markdown()
    assert "CWE-" in md
    written = export_transfer_seeds(report, tmp_path / "seeds")
    assert written
    base = (tmp_path / "seeds").resolve()
    for p in written:
        assert p.exists()
        assert p.stat().st_size > 0
        assert p.resolve().is_relative_to(base)


def test_ignores_comments_and_tests_dir(tmp_path: Path) -> None:
    (tmp_path / "clean.py").write_text("# json.loads\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text('json.loads("{}")\n', encoding="utf-8")
    assert len(scan_and_transfer_patterns(tmp_path).matches) == 0
