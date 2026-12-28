#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sysdhardener_wire_format::decode(data);
    let _ = sysdhardener_wire_format::decode_fs(data);
});
