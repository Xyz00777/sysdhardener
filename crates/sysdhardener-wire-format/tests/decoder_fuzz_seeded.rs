//! Deterministic ring-buffer decoder fuzzing with fixed seeds.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "the test asserts no panic on arbitrary decoder input"
)]

use sysdhardener_wire_format::{decode, decode_fs};

const fn next(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(2_862_933_555_777_941_757)
        .wrapping_add(3_037_000_493);
    *seed
}

#[test]
fn arbitrary_sock_frames_never_panic_the_decoder() {
    let mut seed = 0x1234_5678_9abc_def0_u64;
    for _ in 0..4_096_u32 {
        let len = usize::try_from(next(&mut seed) % 1_025).expect("small length");
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(u8::try_from(next(&mut seed) % 256).expect("byte"));
        }
        let _ = decode(&bytes);
    }
}

#[test]
fn arbitrary_fs_frames_never_panic_the_decoder() {
    let mut seed = 0xfeed_face_cafe_beef_u64;
    for _ in 0..4_096_u32 {
        let len = usize::try_from(next(&mut seed) % 1_025).expect("small length");
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(u8::try_from(next(&mut seed) % 256).expect("byte"));
        }
        let _ = decode_fs(&bytes);
    }
}

#[test]
fn short_frames_are_typed_none() {
    assert!(decode(&[]).is_none());
    assert!(decode(&[0u8; 23]).is_none());
    assert!(decode_fs(&[0u8; 20]).is_none());
}
