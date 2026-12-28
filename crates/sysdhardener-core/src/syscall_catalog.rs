//! Complete per-architecture Linux syscall name catalog.
//!
//! The tables are generated from the Linux headers shipped by the pinned
//! toolchain (`x86_64` `asm/unistd_64.h`; `aarch64` generic 64-bit
//! `asm-generic/unistd.h`) and stored one name per line, with blank lines
//! for unassigned numbers. The catalog is shared by the ptrace observer and
//! future seccomp derivation so both use the same canonical names.

const X86_64_NAMES: &str = include_str!("syscall_names_x86_64.txt");
const AARCH64_NAMES: &str = include_str!("syscall_names_aarch64.txt");

fn table_for(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" => Some(X86_64_NAMES),
        "aarch64" => Some(AARCH64_NAMES),
        _ => None,
    }
}

/// Canonical syscall name for an architecture and syscall number.
#[must_use]
pub fn syscall_name_for_arch(arch: &str, number: u64) -> Option<&'static str> {
    let table = table_for(arch)?;
    let index = usize::try_from(number).ok()?;
    let name = table.lines().nth(index)?;
    (!name.is_empty()).then_some(name)
}

/// Whether a syscall name exists in the catalog for an architecture.
#[must_use]
pub fn syscall_known_for_arch(arch: &str, name: &str) -> bool {
    table_for(arch).is_some_and(|table| table.lines().any(|line| line == name))
}

/// Syscall number for a canonical name on an architecture.
#[must_use]
pub fn syscall_number_for_name(arch: &str, name: &str) -> Option<u64> {
    let table = table_for(arch)?;
    table
        .lines()
        .enumerate()
        .find_map(|(index, line)| (line == name).then_some(u64::try_from(index).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogs_are_unique_and_cover_representative_syscalls() {
        for arch in ["x86_64", "aarch64"] {
            let table = table_for(arch).expect("arch table");
            let names: Vec<&str> = table.lines().filter(|line| !line.is_empty()).collect();
            assert_eq!(
                names.len(),
                names
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
            );
            assert_eq!(
                syscall_name_for_arch(arch, 0),
                Some(if arch == "x86_64" { "read" } else { "io_setup" })
            );
            assert_eq!(syscall_name_for_arch(arch, 472), Some("fchroot"));
            assert_eq!(
                syscall_number_for_name(arch, "openat"),
                Some(if arch == "x86_64" { 257 } else { 56 })
            );
        }
        assert_eq!(syscall_number_for_name("x86_64", "open"), Some(2));
        assert_eq!(syscall_number_for_name("x86_64", "fork"), Some(57));
        assert!(syscall_known_for_arch("x86_64", "open"));
        assert!(!syscall_known_for_arch("aarch64", "open"));
        assert!(syscall_known_for_arch("aarch64", "openat"));
        assert_eq!(syscall_name_for_arch("riscv64", 0), None);
    }

    #[test]
    fn gaps_are_none_but_known_ranges_resolve() {
        assert_eq!(syscall_name_for_arch("x86_64", 337), None);
        assert_eq!(syscall_name_for_arch("x86_64", 1000), None);
    }
}
