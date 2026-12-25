#![forbid(unsafe_code)]

use arena_core::{
    parse_crash_trace, classify_severity, format_hex_slice, format_hex_preview, format_hex_dump,
    ArenaManifest, RingBuffer, AgentWireMsg, ControlCommand,
};

#[test]
fn adversarial_crash_trace_inputs_never_panic() {
    let inputs = [
        "",
        "\0\0\0",
        &"#0 0xdeadbeef in foo\n".repeat(4000),
        &"A".repeat(65536),
        "\u{200E}\u{200F}\u{202A}\u{202C}\u{1F600}\u{1F601}\u{1F602}",
        "AddressSanitizer: ",
        "UBSan: ",
        "Traceback (most recent call last):",
        "thread 'main' panicked at",
        "panic: ",
        "FATAL: ",
    ];
    for input in inputs {
        let _ = parse_crash_trace(input);
        let _ = classify_severity(input);
    }
}

#[test]
fn adversarial_hex_formatters_handle_oob_and_overflow() {
    let empty: &[u8] = &[];
    let full: Vec<u8> = (0u8..=255).collect();

    let cases = [
        (empty, 0usize, 0usize),
        (empty, usize::MAX, usize::MAX),
        (&full, 0, 0),
        (&full, usize::MAX, usize::MAX),
        (&full, 0, 0),
        (&full, 0, usize::MAX),
        (&full, 0, 256),
        (&full, 255, 1),
        (&full, 256, 1),
        (&full, usize::MAX, 1),
    ];

    for (data, offset, length) in cases {
        let _ = format_hex_slice(data, offset, length);
        let _ = format_hex_preview(data, offset);
        let _ = format_hex_dump(data, offset, length);
    }
}

#[test]
fn adversarial_manifest_json_rejects_traversal_and_malformed() {
    let empty_targets = |name: &str, version: u32| {
        format!(
            r#"{{"schema_version":{version},"campaign_name":"{name}","targets":[]}}"#
        )
    };

    let traversal_targets = |id: &str| {
        format!(
            r#"{{"schema_version":1,"campaign_name":"c","targets":[{{"id":"{id}"}}]}}"#
        )
    };

    let deep_nest = "[".repeat(200) + &"]".repeat(200);

    let inputs = [
        "",
        "{not json",
        r#"{"schema_version":0,"campaign_name":"c","targets":[]}"#,
        r#"{"schema_version":2,"campaign_name":"c","targets":[]}"#,
        r#"{"schema_version":1,"campaign_name":"","targets":[]}"#,
        &empty_targets("c", 1),
        &traversal_targets("../etc/passwd"),
        &traversal_targets("foo/bar"),
        &traversal_targets("a; rm -rf /"),
        &deep_nest,
    ];

    for input in inputs {
        assert!(
            ArenaManifest::parse_json(input).is_err(),
            "expected Err for input: {input:?}"
        );
    }
}

#[test]
fn adversarial_ring_buffer_edge_cases() {
    let mut zero = RingBuffer::<u64>::new(0);
    assert_eq!(zero.capacity(), 1);
    for i in 0..10_000 {
        zero.push(i);
    }
    assert_eq!(zero.len(), 1);
    assert_eq!(zero.last(), Some(&9999));

    let mut sixteen = RingBuffer::<u64>::new(16);
    for i in 0..1000 {
        sixteen.push(i);
    }
    assert_eq!(sixteen.len(), 16);
    let tail: Vec<u64> = sixteen.iter().copied().collect();
    let expected: Vec<u64> = (984..1000).collect();
    assert_eq!(tail, expected);
}

#[test]
fn adversarial_wire_messages_never_panic() {
    let inputs = [
        "",
        "{",
        "null",
        "42",
        "[]",
        r#"{"type":"unknown_variant"}"#,
        r#"{"type":"agent","payload":null}"#,
        r#"{"type":"control","payload":null}"#,
        r#"{"type":"agent","payload":{"id":"\0\0\0"}}"#,
        r#"{"type":"control","payload":{"id":"\0\0\0"}}"#,
        r#"{"type":"agent","payload":{"id":"\u{200E}\u{200F}\u{1F600}"}}"#,
        r#"{"type":"control","payload":{"id":"\u{200E}\u{200F}\u{1F600}"}}"#,
        r#"{"type":"agent","payload":{"id":"A"}}"#,
        r#"{"type":"control","payload":{"id":"A"}}"#,
        r#"{"type":"agent","payload":{"id":"A","data":"B"}}"#,
        r#"{"type":"control","payload":{"id":"A","data":"B"}}"#,
        r#"{"type":"agent","payload":{"id":"A","data":"B","extra":"C"}}"#,
        r#"{"type":"control","payload":{"id":"A","data":"B","extra":"C"}}"#,
        r#"{"type":"agent","payload":{"id":"A","data":"B","extra":"C","nested":{"x":1}}}"#,
        r#"{"type":"control","payload":{"id":"A","data":"B","extra":"C","nested":{"x":1}}}"#,
    ];

    for input in inputs {
        assert!(
            serde_json::from_str::<AgentWireMsg>(input).is_err(),
            "expected Err for AgentWireMsg: {input:?}"
        );
        assert!(
            serde_json::from_str::<ControlCommand>(input).is_err(),
            "expected Err for ControlCommand: {input:?}"
        );
    }
}
