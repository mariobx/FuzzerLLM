pub fn decode_tlv(input: &[u8]) -> Option<(u8, &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len = input[1] as usize;
    if len + 2 > input.len() {
        return None;
    }
    Some((tag, &input[2..2 + len]))
}

#[test]
fn test_decode_tlv() {
    assert!(decode_tlv(&[1, 0]).is_some());
}
