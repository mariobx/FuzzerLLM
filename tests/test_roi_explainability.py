from fuzzer_llm.ingestion.roi_explainability import (
    RoiExplanation,
    explain_repository_roi,
    explain_target_roi,
    score_taint_reachability,
)


def _make_parser_target(path="x.py") -> object:
    class _T:
        file_path = path
        language = "python"
        roi_score = 60.0
        tier = "HIGH"
        parser_signals = ["read", "decode"]
        dangerous_sinks = ["eval", "subprocess"]
        branch_complexity = 2
        contract_count = 1
    return _T()


def test_taint_reachability_distinguishes_param_sink_from_dead_helper():
    eval_param = "def parse(buf):\n    return eval(buf)\n"
    rep = score_taint_reachability(eval_param, "python")
    assert rep.reachability_score > 0.5
    assert rep.reachable_sink_details

    dead = "def helper():\n    return eval('1+1')\n"
    rep2 = score_taint_reachability(dead, "python")
    assert rep2.reachability_score < rep.reachability_score
    assert rep2.dead_sink_count >= 1


def test_taint_reachability_multilang_c_and_rust():
    c = "void parse(const char *buf) {\n    strcpy(dst, buf);\n}\n"
    assert score_taint_reachability(c, "c").reachable_sink_details

    rust = "pub fn parse(data: &[u8]) {\n    unsafe { std::slice::from_raw_parts(data.as_ptr(), 4); }\n}\n"
    assert score_taint_reachability(rust, "rust").reachable_sink_details


def test_explain_target_roi_and_repository_report(tmp_path):
    p = tmp_path / "parser.py"
    p.write_text("def parse(buf):\n    return eval(buf)\n")

    class _Repo:
        pass

    repo = _Repo()
    repo.targets = [_make_parser_target(str(p))]

    for expl in explain_repository_roi(repo):
        assert isinstance(expl, RoiExplanation)
        assert expl.factors
        assert expl.to_dict()["summary"]
        assert expl.to_dict()["taint_report"]
        assert len(expl.summary) > 0


def test_hostile_empty_and_malformed_inputs_never_raise():
    score_taint_reachability("", "python")
    score_taint_reachability("def ( : : :\n", "python")
    score_taint_reachability("\ud800", "python")
    explain_target_roi(_make_parser_target("x.py"), "(\n")
    explain_repository_roi(object())