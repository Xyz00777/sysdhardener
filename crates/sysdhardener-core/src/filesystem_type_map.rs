//! Known Linux filesystem type names and statfs magic mapping.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helper is private to the filesystem event module"
)]

const FSTYPE_MAGIC: &[(u64, &str)] = &[
    (0xef53, "ext4"),
    (0x5846_5342, "xfs"),
    (0x9123_683e, "btrfs"),
    (0x0102_1994, "tmpfs"),
    (0x9fa0, "proc"),
    (0x6265_6572, "sysfs"),
    (0x794c_7630, "overlay"),
    (0x1373, "devtmpfs"),
    (0x6367_7270, "cgroup2"),
    (0x8584_58f6, "ramfs"),
    (0x6e73_6673, "nsfs"),
    (0x6573_5546, "fuse"),
    (0x6969, "nfs"),
];

const KNOWN_FSTYPE_NAMES: &[&str] = &[
    "ext2",
    "ext3",
    "ext4",
    "xfs",
    "btrfs",
    "tmpfs",
    "proc",
    "sysfs",
    "overlay",
    "devtmpfs",
    "cgroup2",
    "ramfs",
    "nsfs",
    "fuse",
    "nfs",
    "vfat",
    "squashfs",
    "iso9660",
    "hugetlbfs",
    "mqueue",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "efivarfs",
    "autofs",
    "configfs",
    "fusectl",
    "binfmt_misc",
];

pub(crate) fn map_fstype(value: &str) -> Option<&'static str> {
    if let Some(hex) = value.strip_prefix("0x") {
        let magic = u64::from_str_radix(hex, 16).ok()?;
        return FSTYPE_MAGIC
            .iter()
            .find_map(|(candidate, name)| (*candidate == magic).then_some(*name));
    }
    KNOWN_FSTYPE_NAMES
        .iter()
        .copied()
        .find(|name| *name == value)
}
