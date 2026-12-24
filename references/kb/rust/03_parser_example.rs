#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct HeaderInput {
    version: u8,
    flags: u16,
    body: Vec<u8>,
}

fn parse_header(version: u8, flags: u16, body: &[u8]) -> Result<(), &'static str> {
    if version == 0 || body.is_empty() {
        return Err("empty or zero version");
    }
    let _ = (flags, body[0]);
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(input) = HeaderInput::arbitrary(&mut u) else {
        return;
    };
    if input.body.len() > 4096 {
        return;
    }
    let _ = parse_header(input.version, input.flags, &input.body);
});
