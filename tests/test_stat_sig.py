"""Deterministic offline unit tests for fuzzer_llm.benchmarks.stat_sig."""
from __future__ import annotations

import math

import pytest

from fuzzer_llm.benchmarks.stat_sig import StatResult, mann_whitney_u, varha_delaney_a12

A_ALT = [10, 11, 12, 13, 14]
B_ALT = [1, 2, 3, 4, 5]


def test_separated_samples_yield_large_significant_effect():
    res = mann_whitney_u(A_ALT, B_ALT)

    assert isinstance(res, StatResult)
    assert res.a12 == pytest.approx(1.0)
    assert res.p_value < 0.02
    assert res.significant is True
    assert res.magnitude == "large"
    assert res.n_a == 5
    assert res.n_b == 5


def test_identical_tied_samples_are_negligible():
    res = mann_whitney_u([5, 5, 5, 5], [5, 5, 5, 5])

    assert isinstance(res, StatResult)
    assert res.a12 == pytest.approx(0.5)
    assert res.p_value == pytest.approx(1.0)
    assert res.significant is False
    assert res.magnitude == "negligible"


def test_a12_symmetry():
    a = [1.0, 2.0, 3.0, 4.0]
    b = [2.0, 3.0, 4.0, 5.0]

    assert varha_delaney_a12(a, b) + varha_delaney_a12(b, a) == pytest.approx(1.0)
    assert varha_delaney_a12(A_ALT, B_ALT) + varha_delaney_a12(B_ALT, A_ALT) == pytest.approx(1.0)


def test_non_finite_values_are_filtered_and_preserve_neutral_defaults():
    res = mann_whitney_u([math.nan, math.inf, -math.inf], [1.0, 2.0])

    assert isinstance(res, StatResult)
    assert res.a12 == pytest.approx(0.5)
    assert res.p_value == pytest.approx(1.0)
    assert res.significant is False
    assert res.magnitude == "negligible"
    assert res.n_a == 0
    assert res.n_b == 2


@pytest.mark.parametrize("a,b", [([], []), ([], [1.0, 2.0]), ([1.0], []), ([math.nan], [math.inf])])
def test_empty_inputs_return_neutral_result(a, b):
    res = mann_whitney_u(a, b)

    assert isinstance(res, StatResult)
    assert res.a12 == pytest.approx(0.5)
    assert res.p_value == pytest.approx(1.0)
    assert res.significant is False
    assert res.magnitude == "negligible"
    assert res.n_a == 0 or res.n_b == 0