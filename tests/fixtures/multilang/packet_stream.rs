/* Harder stateful packet parser fixture with nested records & bounds checks (Rust). */

#[derive(Debug, PartialEq, Eq)]
pub struct NetPacket<'a> {
    pub version: u8,
    pub kind: u8,
    pub payload: &'a [u8],
}

pub fn decode_packet_stream(mut data: &[u8]) -> Result<Vec<NetPacket<'_>>, &'static str> {
    let mut packets = Vec::new();
    while !data.is_empty() {
        if data.len() < 4 {
            return Err("truncated header");
        }
        if &data[0..2] != b"NP" {
            return Err("bad magic");
        }
        let version = data[2];
        let kind = data[3];
        if version == 0 || version > 3 {
            return Err("invalid version");
        }
        data = &data[4..];
        if data.len() < 2 {
            return Err("missing length");
        }
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        data = &data[2..];
        if len > data.len() {
            return Err("truncated payload");
        }
        let (payload, rest) = data.split_at(len);
        packets.push(NetPacket { version, kind, payload });
        data = rest;
    }
    Ok(packets)
}
