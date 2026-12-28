//! Activity frame and object compatibility contracts.
#![allow(
    clippy::indexing_slicing,
    reason = "fixed offsets in a known-size test frame"
)]
use sysdhardener_wire_format::activity::{
    ENTER, ERROR, Frame, INTERRUPTED, SUCCESS, entry_code, outcome,
};

fn decode(kind: u32, code: u32) -> Option<Frame> {
    let mut bytes = [0_u8; 32];
    bytes[0] = 9;
    bytes[16] = 1;
    bytes[20] = 1;
    bytes[24..28].copy_from_slice(&kind.to_le_bytes());
    bytes[28..].copy_from_slice(&code.to_le_bytes());
    Frame::decode(&bytes, 9)
}

#[test]
fn entry_scalars_are_masked_and_distinguish_zero_from_absence() {
    for (nr, mask) in [
        (428, 0x9001),
        (432, 15),
        (433, 15),
        (436, 6),
        (439, 7),
        (442, 0x9100),
        (452, 0o7777),
    ] {
        assert_eq!(decode(ENTER, nr).map(Frame::scalar), Some(None));
        for (arg, expected) in [(0, 0), (u32::MAX, mask)] {
            let code = entry_code(nr, arg);
            assert_eq!(decode(ENTER, code).map(Frame::syscall_number), Some(nr));
            assert_eq!(decode(ENTER, code).and_then(Frame::scalar), Some(expected));
            assert!(decode(SUCCESS, code).is_none());
            assert!(decode(ENTER, code | (1 << 30)).is_none());
        }
    }
    for nr in [10, 41, 257, 435, 437, 4095] {
        assert_eq!(entry_code(nr, u32::MAX), nr);
        assert!(decode(ENTER, nr | (1 << 31)).is_none());
    }
    assert!(decode(ENTER, 0x01c4 | (1 << 12)).is_none());
}

#[test]
fn strict_scope_length_and_tag() {
    assert_eq!(size_of::<Frame>(), 32);
    let mut bytes = [0_u8; 33];
    bytes[0] = 9;
    bytes[16] = 1;
    bytes[20] = 1;
    bytes[24..28].copy_from_slice(&ENTER.to_le_bytes());
    assert!(Frame::decode(&bytes[..32], 9).is_some());
    assert!(Frame::decode(&bytes[..32], 8).is_none());
    assert!(Frame::decode(&bytes[..31], 9).is_none());
    assert!(Frame::decode(&bytes, 9).is_none());
    bytes[24] = 255;
    assert!(Frame::decode(&bytes[..32], 9).is_none());
}

#[test]
fn return_categories_discard_values() {
    assert_eq!(outcome(0x7fff_0000_1234), SUCCESS);
    assert_eq!(outcome(-13), ERROR);
    assert_eq!(outcome(-4), INTERRUPTED);
    assert_eq!(outcome(-512), INTERRUPTED);
}
