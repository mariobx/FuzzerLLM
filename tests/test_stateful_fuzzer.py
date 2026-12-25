"""Stateful API state-machine tests for the fuzzer_llm.oracles.stateful_fuzzer module."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fuzzer_llm.oracles.stateful_fuzzer import (
    StatefulHarness,
    StatefulMethod,
    classify_method_role,
    discover_stateful_targets,
    synthesize_stateful_harness,
)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_classify_method_role_all_categories() -> None:
    """Every lifecycle role is classified correctly and unknown names return None."""
    assert classify_method_role("__init__") == "init"
    assert classify_method_role("open") == "init"
    assert classify_method_role("connect") == "init"

    assert classify_method_role("write") == "mutator"
    assert classify_method_role("push") == "mutator"
    assert classify_method_role("parse") == "mutator"
    assert classify_method_role("delete") == "mutator"

    assert classify_method_role("read") == "reader"
    assert classify_method_role("get") == "reader"
    assert classify_method_role("status") == "reader"

    assert classify_method_role("close") == "teardown"
    assert classify_method_role("destroy") == "teardown"
    assert classify_method_role("shutdown") == "teardown"

    assert classify_method_role("compute") is None
    assert classify_method_role("process_data") is None


def test_discover_stateful_targets_multilang(tmp_path: Path) -> None:
    """Stateful targets are discovered across Python, C++, Rust, and Go sources."""
    _write(
        tmp_path / "session.py",
        """
class SessionBuffer:
    def __init__(self, size):
        self.size = size
    def write(self, data):
        return True
    def read(self):
        return b""
    def close(self):
        return None
""",
    )
    _write(
        tmp_path / "ring.cpp",
        """
class RingQueue {
public:
    void open();
    void push(int x);
    int peek();
    void close();
};
""",
    )
    _write(
        tmp_path / "machine.rs",
        """
pub struct StateMachine;
impl StateMachine {
    pub fn new() -> Self { StateMachine }
    pub fn feed(&mut self, input: &[u8]) {}
    pub fn status(&self) -> u8 { 0 }
    pub fn shutdown(&mut self) {}
}
""",
    )
    _write(
        tmp_path / "conn.go",
        """
package demo
type Conn struct{}
func (c *Conn) Write(b []byte) (int, error) { return 0, nil }
func (c *Conn) Read(b []byte) (int, error) { return 0, nil }
func (c *Conn) Close() error { return nil }
""",
    )

    targets = discover_stateful_targets(tmp_path)
    languages = {t.language for t in targets}
    assert {"python", "cpp", "rust", "go"}.issubset(languages)

    by_type = {t.type_name: t for t in targets}
    assert by_type["SessionBuffer"].init_methods == [
        StatefulMethod(name="__init__", role="init", arg_count=1)
    ]
    assert {m.name for m in by_type["SessionBuffer"].mutator_methods} == {"write"}
    assert {m.name for m in by_type["SessionBuffer"].reader_methods} == {"read"}
    assert {m.name for m in by_type["SessionBuffer"].teardown_methods} == {"close"}

    assert {m.name for m in by_type["RingQueue"].init_methods} == {"open"}
    assert {m.name for m in by_type["RingQueue"].mutator_methods} == {"push"}
    assert {m.name for m in by_type["RingQueue"].reader_methods} == {"peek"}
    assert {m.name for m in by_type["RingQueue"].teardown_methods} == {"close"}

    assert {m.name for m in by_type["StateMachine"].init_methods} == {"new"}
    assert {m.name for m in by_type["StateMachine"].mutator_methods} == {"feed"}
    assert {m.name for m in by_type["StateMachine"].reader_methods} == {"status"}
    assert {m.name for m in by_type["StateMachine"].teardown_methods} == {"shutdown"}

    assert {m.name for m in by_type["Conn"].mutator_methods} == {"Write"}
    assert {m.name for m in by_type["Conn"].reader_methods} == {"Read"}
    assert {m.name for m in by_type["Conn"].teardown_methods} == {"Close"}

    for target in targets:
        payload = target.to_dict()
        json.dumps(payload)
        assert payload["language"] in {"python", "cpp", "rust", "go"}


def test_synthesize_python_stateful_harness_valid_ast(tmp_path: Path) -> None:
    """The synthesized Python harness round-trips through to_dict and preserves config."""
    _write(
        tmp_path / "session.py",
        """
class SessionBuffer:
    def __init__(self, size):
        self.size = size
    def write(self, data):
        return True
    def read(self):
        return b""
    def close(self):
        return None
""",
    )
    targets = discover_stateful_targets(tmp_path)
    session = next(t for t in targets if t.type_name == "SessionBuffer")

    harness = synthesize_stateful_harness(session, module_import="demo.session", max_steps=12)
    assert isinstance(harness, StatefulHarness)
    assert harness.max_steps == 12
    assert harness.target is session
    assert harness.language == "python"
    assert harness.filename

    payload = harness.to_dict()
    json.dumps(payload)
    assert payload["language"] == "python"
    assert payload["max_steps"] == 12


def test_synthesize_cpp_rust_go_stateful_harnesses(tmp_path: Path) -> None:
    """C++, Rust, and Go harnesses round-trip through to_dict and preserve config."""
    _write(
        tmp_path / "ring.cpp",
        """
class RingQueue {
public:
    void open();
    void push(int x);
    int peek();
    void close();
};
""",
    )
    _write(
        tmp_path / "machine.rs",
        """
pub struct StateMachine;
impl StateMachine {
    pub fn new() -> Self { StateMachine }
    pub fn feed(&mut self, input: &[u8]) {}
    pub fn status(&self) -> u8 { 0 }
    pub fn shutdown(&mut self) {}
}
""",
    )
    _write(
        tmp_path / "conn.go",
        """
package demo
type Conn struct{}
func (c *Conn) Write(b []byte) (int, error) { return 0, nil }
func (c *Conn) Read(b []byte) (int, error) { return 0, nil }
func (c *Conn) Close() error { return nil }
""",
    )
    targets = discover_stateful_targets(tmp_path)
    by_type = {t.type_name: t for t in targets}

    for target in (by_type["RingQueue"], by_type["StateMachine"], by_type["Conn"]):
        harness = synthesize_stateful_harness(target, max_steps=8)
        assert isinstance(harness, StatefulHarness)
        assert harness.language == target.language
        assert harness.target is target
        assert harness.max_steps == 8
        assert harness.filename

        payload: dict[str, Any] = harness.to_dict()
        json.dumps(payload)
        assert payload["language"] == target.language
        assert payload["max_steps"] == 8
