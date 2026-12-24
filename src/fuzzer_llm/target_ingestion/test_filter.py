"""Heuristic scoring of how likely a piece of Python code is test code."""

from __future__ import annotations

import ast
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

TEST_IMPORT_MODULES = frozenset({"pytest", "unittest", "mock", "magicmock", "patch", "nose"})
MOCK_CALL_NAMES = frozenset({"MagicMock", "Mock", "AsyncMock", "patch"})
TEST_DECORATOR_NAMES = frozenset({"fixture", "patch", "parametrize", "mock", "mark"})

_WEIGHT_TESTCASE = 1.0
_WEIGHT_TEST_NAMING = 0.8
_WEIGHT_TEST_DECORATOR = 0.8
_WEIGHT_TEST_IMPORT = 0.6
_WEIGHT_MOCK_CALL = 0.6
_ASSERTION_WEIGHT = 0.4
_ASSERTION_DENSITY_TARGET = 0.10
_TEST_PATH_SCORE = 0.9


def _dotted_name(node: ast.expr | None) -> str | None:
    """Return the dotted source name for a Name/Attribute expression, else None."""
    if node is None:
        return None
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return None


def _has_init(node: ast.ClassDef) -> bool:
    return any(
        isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == "__init__"
        for stmt in node.body
    )


def _assertion_density(tree: ast.AST) -> float:
    statements = 0
    assertions = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            statements += 1
            if isinstance(node, ast.Assert):
                assertions += 1
    if statements == 0:
        return 0.0
    return assertions / statements


def _matches_test_path(file_path: str | Path) -> bool:
    text = str(file_path).replace("\\", "/")
    name = text.rsplit("/", 1)[-1]
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith("_test.py"):
        return True
    return "/tests/" in text or "/test/" in text


class TestCodeClassifier(ast.NodeVisitor):
    """Collect weighted evidence that the visited AST represents test code."""

    def __init__(self) -> None:
        self.inherits_test_case = False
        self.has_test_naming = False
        self.has_test_decorator = False
        self.has_test_import = False
        self.has_mock_call = False

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for base in node.bases:
            base_name = _dotted_name(base)
            if base_name is not None and base_name.split(".")[-1] == "TestCase":
                self.inherits_test_case = True
                break
        if node.name.startswith("Test") and not _has_init(node):
            self.has_test_naming = True
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if node.name.startswith("test_") or node.name.endswith("_test"):
            self.has_test_naming = True
        for decorator in node.decorator_list:
            deco_name = _dotted_name(decorator)
            if deco_name is None:
                continue
            segments = deco_name.split(".")
            if segments[0] in TEST_DECORATOR_NAMES or segments[-1] in TEST_DECORATOR_NAMES:
                self.has_test_decorator = True
                break
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name.split(".")[0] in TEST_IMPORT_MODULES:
                self.has_test_import = True
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module is not None and node.module.split(".")[0] in TEST_IMPORT_MODULES:
            self.has_test_import = True
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func_name = _dotted_name(node.func)
        if func_name is not None and func_name.split(".")[-1] in MOCK_CALL_NAMES:
            self.has_mock_call = True
        self.generic_visit(node)

    def score(self, assertion_density: float) -> float:
        total = 0.0
        if self.inherits_test_case:
            total += _WEIGHT_TESTCASE
        if self.has_test_naming:
            total += _WEIGHT_TEST_NAMING
        if self.has_test_decorator:
            total += _WEIGHT_TEST_DECORATOR
        if self.has_test_import:
            total += _WEIGHT_TEST_IMPORT
        if self.has_mock_call:
            total += _WEIGHT_MOCK_CALL
        if assertion_density > _ASSERTION_DENSITY_TARGET:
            total += _ASSERTION_WEIGHT
        elif assertion_density > 0.0:
            total += _ASSERTION_WEIGHT * (assertion_density / _ASSERTION_DENSITY_TARGET)
        return max(0.0, min(1.0, total))


def _as_tree(node_or_source: str | ast.AST) -> ast.AST | None:
    if isinstance(node_or_source, ast.AST):
        return node_or_source
    if not isinstance(node_or_source, str):
        raise TypeError(f"expected str or ast.AST, got {type(node_or_source).__name__}")
    if not node_or_source.strip():
        return None
    return ast.parse(node_or_source)


def compute_test_probability(
    node_or_source: str | ast.AST,
    file_path: str | Path | None = None,
) -> float:
    """Return a 0.0-1.0 probability that *node_or_source* is test code."""
    path_score = (
        _TEST_PATH_SCORE
        if file_path is not None and _matches_test_path(file_path)
        else None
    )
    try:
        tree = _as_tree(node_or_source)
    except SyntaxError:
        logger.debug("compute_test_probability: SyntaxError while parsing source")
        return path_score if path_score is not None else 0.0
    if tree is None:
        return path_score if path_score is not None else 0.0
    classifier = TestCodeClassifier()
    classifier.visit(tree)
    score = classifier.score(_assertion_density(tree))
    if path_score is not None:
        score = max(score, path_score)
    return score


def is_test_code(
    node_or_source: str | ast.AST,
    threshold: float = 0.8,
    file_path: str | Path | None = None,
) -> bool:
    """Return True when the test probability meets *threshold*."""
    if threshold < 0.0 or threshold > 1.0:
        return False
    return compute_test_probability(node_or_source, file_path=file_path) >= threshold