import json

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _write_json(path, payload):
    return _write(path, json.dumps(payload, indent=2))


def test_build_recipes_and_super_corpus_cli(tmp_path):
    recipes_dir = tmp_path / "recipes"

    harness = tmp_path / "harness.c"
    _write(
        harness,
        "extern void __libfuzzer_test_one_input(const unsigned char *data, size_t size);\n"
        "void __libfuzzer_test_one_input(const unsigned char *data, size_t size) {}\n",
    )

    result = runner.invoke(
        app,
        [
            "build-recipes",
            "demo",
            str(harness),
            "--lang",
            "c",
            "--sanitizers",
            "asan,cov",
            "--out",
            str(recipes_dir),
            "--json",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert "build_asan.sh" in data["scripts"]

    build_script = recipes_dir / "build_asan.sh"
    assert build_script.is_file()

    proj = tmp_path / "proj"
    _write(
        proj / "p.c",
        "#include <string.h>\n"
        "#include <stddef.h>\n"
        "int f(const unsigned char *data, size_t size) {\n"
        '    return memcmp(data, "W19!", 4) == 0;\n'
        "}\n",
    )

    sc_out = tmp_path / "sc"
    result = runner.invoke(
        app,
        ["super-corpus", str(proj), "--out", str(sc_out), "--json"],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["minimized_seeds_total"] >= 1


def test_compile_check_and_plan_fleet_cli(tmp_path):
    ok_py = tmp_path / "ok.py"
    _write(
        ok_py,
        "def main() -> None:\n"
        "    print('hello')\n\n\n"
        "if __name__ == '__main__':\n"
        "    main()\n",
    )

    result = runner.invoke(
        app,
        ["compile-check", str(ok_py), "--lang", "python", "--json"],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["success"] is True

    hosts = tmp_path / "hosts.json"
    _write_json(
        hosts,
        [{"host_id": "h1", "cpu_cores": 8, "ram_gb": 16.0}],
    )

    targets = tmp_path / "targets.json"
    _write_json(
        targets,
        [{"target_id": "t1", "language": "c", "binary_path": "b", "roi_score": 8.0}],
    )

    result = runner.invoke(
        app,
        ["plan-fleet", "camp", str(hosts), str(targets), "--json"],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["hosts_used"] == 1


def test_audit_report_optimize_dict_triage_exploit_diff_sarif_cli(tmp_path):
    repo = tmp_path / "repo"
    _write(
        repo / "p.c",
        "#include <string.h>\n"
        "#include <stddef.h>\n"
        "void f(unsigned char *p) {\n"
        "    memcpy(p, \"x\", 1);\n"
        "}\n",
    )

    audit_out = tmp_path / "audit"
    result = runner.invoke(
        app,
        ["audit-report", str(repo), "--out", str(audit_out), "--json"],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    assert (audit_out / "audit_report.html").is_file()

    a_dict = tmp_path / "a.dict"
    _write(a_dict, "alpha\nalpha\nbeta\n")

    out_dict = tmp_path / "merged.dict"
    result = runner.invoke(
        app,
        ["optimize-dict", str(a_dict), "--out", str(out_dict), "--json"],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    assert out_dict.is_file()

    crashes = tmp_path / "crashes.json"
    _write_json(
        crashes,
        [
            {
                "crash_id": "c1",
                "error_kind": "heap-use-after-free",
                "raw_stderr": "heap-use-after-free",
            }
        ],
    )

    result = runner.invoke(
        app,
        ["triage-exploit", str(crashes), "--json"],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["exploitable"] == 1

    base = tmp_path / "base.sarif"
    _write(
        base,
        json.dumps(
            {
                "version": "2.1.0",
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "runs": [],
            }
        ),
    )

    pr = tmp_path / "pr.sarif"
    _write(
        pr,
        json.dumps(
            {
                "version": "2.1.0",
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "runs": [
                    {
                        "tool": {"driver": {"name": "test", "rules": []}},
                        "results": [{"ruleId": "R1", "level": "error"}],
                    }
                ],
            }
        ),
    )

    result = runner.invoke(
        app,
        ["diff-sarif", str(base), str(pr), "--fail-on-new", "--json"],
        catch_exceptions=False,
    )
    assert result.exit_code == 1, result.output
    data = json.loads(result.output)
    assert data["verdict"] == "FAIL_NEW_FINDINGS"
