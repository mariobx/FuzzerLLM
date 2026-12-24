"""Maintainability-index based smell detection built on radon."""

from __future__ import annotations

import logging

try:
    from radon.metrics import mi_visit
except ImportError:  # radon is optional; smell scoring degrades to "not smelly"
    mi_visit = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)


def compute_maintainability_index(python_code: str) -> float | None:
    """Return the maintainability index of *python_code*, or None if unavailable."""
    if not python_code or not python_code.strip():
        logger.debug("compute_maintainability_index: empty input")
        return None
    if mi_visit is None:
        logger.debug("compute_maintainability_index: radon is not installed")
        return None
    try:
        score = mi_visit(python_code, multi=True)
    except SyntaxError:
        logger.debug("compute_maintainability_index: SyntaxError in input code")
        return None
    except ValueError:
        logger.debug("compute_maintainability_index: ValueError raised by radon")
        return None
    return float(score)


def is_smelly(python_code: str, threshold: float = 65.0) -> bool:
    """Return True when the maintainability index falls below *threshold*."""
    score = compute_maintainability_index(python_code)
    if score is None:
        return False
    return score < threshold