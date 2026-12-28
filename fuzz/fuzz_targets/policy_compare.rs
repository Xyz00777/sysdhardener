#![no_main]

use libfuzzer_sys::fuzz_target;
use sysdhardener_core::{
    EffectivePolicy, UnitFragment, compare_policies, policy_implications, render_policy_diff,
    validate_policy,
};

fn parse(text: &str) -> Option<EffectivePolicy> {
    EffectivePolicy::parse(&[UnitFragment {
        label: "fuzz.conf".to_owned(),
        text: text.to_owned(),
    }])
    .ok()
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let (left, right) = text.split_once('\0').unwrap_or((&text, ""));
    if let (Some(current), Some(candidate)) = (parse(left), parse(right)) {
        let comparison = compare_policies(&current, &candidate);
        let _ = serde_json::to_vec(&comparison);
        let _ = render_policy_diff("fuzz.service", &current, &candidate);
        let _ = policy_implications(&candidate);
        let _ = validate_policy(&candidate);
    }
});
