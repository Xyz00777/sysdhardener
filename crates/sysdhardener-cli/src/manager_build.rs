//! Build flags reported by the running system manager, independent of the
//! observer backend and of the systemctl client installed on disk.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use sysdhardener_core::SystemdVersion;

pub fn probe() -> (Option<SystemdVersion>, Option<bool>) {
    query().as_deref().map(parse).unwrap_or_default()
}

fn query() -> Option<String> {
    let path = [
        "/usr/bin/systemctl",
        "/bin/systemctl",
        "/run/current-system/sw/bin/systemctl",
    ]
    .into_iter()
    .find(|path| Path::new(path).is_file())?;
    let mut command = Command::new(path);
    // In particular, never inherit a caller-supplied D-Bus address.
    command.env_clear().env("LC_ALL", "C").args([
        "--system",
        "--no-pager",
        "--no-ask-password",
        "show",
        "--property=Version,Features",
    ]);
    let deadline = Instant::now().checked_add(Duration::from_secs(2))?;
    crate::monitor::show::output(&mut command, deadline).ok()
}

fn parse(text: &str) -> (Option<SystemdVersion>, Option<bool>) {
    let mut version = None;
    let mut features = None;
    for line in text.lines() {
        match line.split_once('=') {
            Some(("Version", value)) if version.is_none() => version = Some(value),
            Some(("Features", value)) if features.is_none() => features = Some(value),
            _ => return (None, None),
        }
    }
    // Never pair a manager flag with a fallback client version during upgrades.
    let major = version
        .and_then(|value| value.split(['.', '-', '+', '~', ' ']).next())
        .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|major| *major > 0);
    major.map_or((None, None), |major| {
        (
            Some(SystemdVersion { major }),
            features.and_then(parse_flag),
        )
    })
}

fn parse_flag(features: &str) -> Option<bool> {
    let mut flags = features
        .split_ascii_whitespace()
        .filter_map(|token| match token {
            "+BPF_FRAMEWORK" => Some(true),
            "-BPF_FRAMEWORK" => Some(false),
            _ => None,
        });
    let flag = flags.next()?;
    flags.next().is_none().then_some(flag)
}

pub const fn label(flag: Option<bool>) -> &'static str {
    match flag {
        Some(true) => "build_present_enforcement_unverified",
        Some(false) => "disabled",
        None => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::{SystemdVersion, parse};

    #[test]
    fn flags_require_a_valid_version_in_the_same_manager_response() {
        let version = Some(SystemdVersion { major: 259 });
        assert_eq!(
            parse("Version=259.9-0ubuntu0.1\nFeatures=+PAM +BPF_FRAMEWORK -AUDIT\n"),
            (version, Some(true))
        );
        assert_eq!(
            parse("Features=-BPF_FRAMEWORK +BPF\nVersion=259"),
            (version, Some(false))
        );
        assert_eq!(parse("Version=259"), (version, None));
        for text in [
            "Features=+BPF_FRAMEWORK",
            "Version=0\nFeatures=+BPF_FRAMEWORK",
            "Version=invalid\nFeatures=-BPF_FRAMEWORK",
            "Version=259\nVersion=260\nFeatures=+BPF_FRAMEWORK",
        ] {
            assert_eq!(parse(text), (None, None), "{text}");
        }
    }

    #[test]
    fn only_a_single_signed_manager_feature_counts() {
        for text in [
            "",
            "Features=+BPF",
            "Features=BPF_FRAMEWORK",
            "Features=+BPF_FRAMEWORK_EXTRA",
            "Features=-BPF_FRAMEWORK +BPF_FRAMEWORK",
            "Features=+BPF_FRAMEWORK\nFeatures=-BPF_FRAMEWORK",
            "systemd 262\n+PAM +BPF_FRAMEWORK",
        ] {
            assert_eq!(parse(&format!("Version=259\n{text}")).1, None, "{text}");
        }
    }
}
