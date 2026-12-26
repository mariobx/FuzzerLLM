"""Deterministic offline unit tests for auto_dict_extractor (Wave G M535)."""

from fuzzer_llm.verification.auto_dict_extractor import (
    extract_dict_tokens,
    render_libfuzzer_dict,
)


def test_python_ast_extracts_deduplicated_tokens():
    src = 'x = "HTTP/1.1"\ny = b"Content-Type"\nz = "HTTP/1.1"\nw = 0xdeadbeef'
    tokens = extract_dict_tokens(src, language="python")
    assert "HTTP/1.1" in tokens
    assert "Content-Type" in tokens
    assert len(tokens) == len(set(tokens)), "tokens must be deduplicated"


def test_python_fallback_on_broken_syntax():
    src = 'x = "HTTP/1.1"\ny = (((broken syntax'
    tokens = extract_dict_tokens(src, language="python")
    assert any("HTTP" in t for t in tokens), "regex fallback should find HTTP token"


def test_c_source_extracts_memcmp_and_hex():
    src = 'memcmp(buf, "HTTP/1.1", 8);\nuint32_t magic = 0xdeadbeef;'
    tokens = extract_dict_tokens(src, language="c")
    assert "HTTP/1.1" in tokens
    assert any("deadbeef" in t for t in tokens), "hex literal should appear"


def test_render_escapes_special_characters():
    tokens = ['a"b', "c\\d", "e\nf", "g\rh", "i\tj"]
    result = render_libfuzzer_dict(tokens)
    assert '\\"' in result
    assert "\\\\" in result
    assert "\\n" in result
    assert "\\r" in result
    assert "\\t" in result


def test_render_escapes_nonprintable_as_hex():
    tokens = [bytes([0x01, 0x41, 0xFF])]
    result = render_libfuzzer_dict(tokens)
    assert "\\x01" in result
    assert "A" in result
    assert "\\xff" in result


def test_render_format_tok_nnn():
    result = render_libfuzzer_dict(["AB", "CD"])
    lines = result.strip().split("\n")
    assert lines[0].startswith('tok_000="')
    assert lines[1].startswith('tok_001="')


def test_max_tokens_cap():
    src = "\n".join(f's{i} = "token_{i:04d}"' for i in range(50))
    tokens = extract_dict_tokens(src, max_tokens=5)
    assert len(tokens) <= 5


def test_deterministic_ordering():
    src = 'a = "HTTP/1.1"\nb = "Content-Type"\nc = "HTTP/1.1"'
    t1 = extract_dict_tokens(src)
    t2 = extract_dict_tokens(src)
    assert t1 == t2


def test_empty_source_returns_empty():
    assert extract_dict_tokens("") == []


def test_lone_surrogate_never_raises():
    src = "x = \U0001fffe\0000"
    result = extract_dict_tokens(src)
    assert isinstance(result, list)


def test_render_empty_tokens():
    assert render_libfuzzer_dict([]) == ""