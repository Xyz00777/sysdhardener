//! Deterministic parser fuzzing with fixed seeds.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "the test asserts no panic on arbitrary parser input"
)]

use sysdhardener_core::parse_fixture_v1;

const fn next(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *seed
}

#[test]
fn arbitrary_bytes_never_panic_the_fixture_parser() {
    let mut seed = 0x5eed_1234_abcd_9876_u64;
    for case in 0..2_048_u32 {
        let len = usize::try_from(next(&mut seed) % 513).expect("small length");
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(u8::try_from(next(&mut seed) % 256).expect("byte"));
        }
        let result = parse_fixture_v1(&bytes);
        assert!(
            result.is_err() || result.is_ok(),
            "case {case} must return a typed result"
        );
    }
}

#[test]
fn byte_mutations_of_a_valid_fixture_never_panic() {
    let base = std::fs::read("tests/fixtures/happy.json").expect("fixture readable");
    let mut seed = 0x0ddc_0ffe_e15e_beef_u64;
    for _ in 0..1_024_u32 {
        let mut bytes = base.clone();
        let index = usize::try_from(next(&mut seed) % u64::try_from(bytes.len()).expect("len"))
            .expect("index");
        let value = u8::try_from(next(&mut seed) % 256).expect("byte");
        if let Some(slot) = bytes.get_mut(index) {
            *slot = value;
        }
        let _ = parse_fixture_v1(&bytes);
    }
}
