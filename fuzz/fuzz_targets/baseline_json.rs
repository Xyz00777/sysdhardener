#![no_main]

use libfuzzer_sys::fuzz_target;
use sysdhardener_core::{
    ApprovedBaseline, EffectivePolicy, PolicyException, PolicyProfile, apply_profile, check_drift,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(baseline) = serde_json::from_slice::<ApprovedBaseline>(data) {
        let current = EffectivePolicy::default();
        let _ = check_drift(&baseline, &current, &[], 0);
        let _ = serde_json::to_vec(&baseline.policy.redacted());
    }
    if let Ok(exceptions) = serde_json::from_slice::<Vec<PolicyException>>(data) {
        let current = EffectivePolicy::default();
        let _ = apply_profile(PolicyProfile::Strict, &current, &exceptions, true, 0);
    }
});
