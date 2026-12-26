"""Deterministic offline tests for M475: tree-sitter Kotlin & Swift CKG extraction."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.ingestion.ckg_builder import build_ckg
from fuzzer_llm.ingestion.kotlin_ckg import extract_kotlin_symbols
from fuzzer_llm.ingestion.scanner import SourceFile, discover_source_files
from fuzzer_llm.ingestion.swift_ckg import extract_swift_symbols

KOTLIN_SOURCE = """\
package example

import kotlin.collections.List

fun <T : Comparable<List<T>>> parseNested(items: List<T>, data: ByteArray): Int {
    return decodeHeader(items.size)
}

fun String.decodeHeader(limit: Int): ByteArray {
    return this.encodeToByteArray()
}

fun multilineSignature(
    first: Int,
    second: String,
    third: List<Byte>
): Boolean {
    return first > 0 && second.isNotEmpty() && third.isNotEmpty()
}

suspend fun fetchRemote(url: String): String {
    return url.trim()
}

private fun helperInternal(value: Int): Int {
    return value * 2
}
"""

SWIFT_SOURCE = """\
import Foundation

public func decodePacket<T: Collection>(_ buf: [UInt8], extra: T) -> Int {
    return buf.count
}

extension Parser {
    public func parseFrame(
        data: Data,
        count: Int
    ) -> Bool {
        return data.count == count
    }

    private func internalCheck(ptr: UnsafeRawPointer) -> Bool {
        return ptr != nil
    }
}

public func fetchRemote(url: String) async -> String {
    return url.trimmingCharacters(in: .whitespaces)
}

private func localHelper(value: Int) -> Int {
    return value * 2
}
"""


def _make_sf(rel_path: str, language: str, src: str) -> SourceFile:
    return SourceFile(
        rel_path=rel_path,
        abs_path=str(Path("/virtual") / rel_path),
        language=language,
        size_bytes=len(src),
        is_test_file=False,
    )


def test_extract_kotlin_symbols() -> None:
    sf = _make_sf("example/Fixture.kt", "kotlin", KOTLIN_SOURCE)
    symbols, _raw_calls = extract_kotlin_symbols(sf, KOTLIN_SOURCE)
    by_name = {sym.name: sym for sym in symbols}

    assert isinstance(symbols, list)
    assert all(isinstance(sym, object) for sym in symbols)

    parse_nested = by_name["parseNested"]
    assert [(p.name, p.type_annotation) for p in parse_nested.parameters] == [
        ("items", "List<T>"),
        ("data", "ByteArray"),
    ]
    assert parse_nested.is_async is False
    assert parse_nested.is_exported is True
    assert "decodeHeader" in parse_nested.callee_names
    assert parse_nested.start_line == 5
    assert parse_nested.end_line == 7

    decode_header = by_name["decodeHeader"]
    assert [(p.name, p.type_annotation) for p in decode_header.parameters] == [
        ("limit", "Int"),
    ]
    assert decode_header.is_async is False
    assert decode_header.is_exported is True
    assert decode_header.start_line == 9
    assert decode_header.end_line == 11

    multiline = by_name["multilineSignature"]
    assert [(p.name, p.type_annotation) for p in multiline.parameters] == [
        ("first", "Int"),
        ("second", "String"),
        ("third", "List<Byte>"),
    ]
    assert multiline.start_line == 13
    assert multiline.end_line == 19

    fetch_remote = by_name["fetchRemote"]
    assert fetch_remote.is_async is True
    assert fetch_remote.is_exported is True
    assert "trim" in fetch_remote.callee_names
    assert fetch_remote.start_line == 21
    assert fetch_remote.end_line == 23

    helper = by_name["helperInternal"]
    assert helper.is_async is False
    assert helper.is_exported is False
    assert helper.start_line == 25
    assert helper.end_line == 27


def test_extract_swift_symbols() -> None:
    sf = _make_sf("Sources/Fixture.swift", "swift", SWIFT_SOURCE)
    symbols, _raw_calls = extract_swift_symbols(sf, SWIFT_SOURCE)
    by_name = {sym.name: sym for sym in symbols}

    assert isinstance(symbols, list)
    assert all(isinstance(sym, object) for sym in symbols)

    decode_packet = by_name["decodePacket"]
    assert [(p.name, p.type_annotation) for p in decode_packet.parameters] == [
        ("buf", "[UInt8]"),
        ("extra", "T"),
    ]
    assert decode_packet.is_async is False
    assert decode_packet.is_exported is True
    assert decode_packet.has_unsafe is False
    assert decode_packet.start_line == 3
    assert decode_packet.end_line == 5

    parse_frame = by_name["parseFrame"]
    assert [(p.name, p.type_annotation) for p in parse_frame.parameters] == [
        ("data", "Data"),
        ("count", "Int"),
    ]
    assert parse_frame.is_async is False
    assert parse_frame.is_exported is True
    assert parse_frame.start_line == 8
    assert parse_frame.end_line == 13

    internal_check = by_name["internalCheck"]
    assert internal_check.is_exported is False
    assert internal_check.has_unsafe is True
    assert internal_check.start_line == 15
    assert internal_check.end_line == 17

    fetch_remote = by_name["fetchRemote"]
    assert fetch_remote.is_async is True
    assert fetch_remote.is_exported is True
    assert fetch_remote.start_line == 20
    assert fetch_remote.end_line == 22

    local_helper = by_name["localHelper"]
    assert local_helper.is_exported is False
    assert local_helper.start_line == 24
    assert local_helper.end_line == 26


def test_build_ckg_over_temp_dir(tmp_path: Path) -> None:
    kt_file = tmp_path / "Fixture.kt"
    swift_file = tmp_path / "Fixture.swift"
    kt_file.write_text(KOTLIN_SOURCE, encoding="utf-8")
    swift_file.write_text(SWIFT_SOURCE, encoding="utf-8")

    found = discover_source_files(tmp_path)
    assert isinstance(found, list)
    assert all(isinstance(sf, SourceFile) for sf in found)
    found_abs_paths = {str(sf.abs_path) for sf in found}
    assert {str(kt_file), str(swift_file)} <= found_abs_paths

    ckg = build_ckg(tmp_path, found)
    names = {sym.name for sym in ckg.symbols.values()}
    assert {"parseNested", "decodeHeader", "decodePacket", "parseFrame"} <= names

    assert ckg.call_edges, "expected call edges in CKG"
    assert any(
        any(n in edge[0] for n in names) and any(n in edge[1] for n in names)
        for edge in ckg.call_edges
    )