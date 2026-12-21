//! Filesystem metadata capture (device identity and process umask).
#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) markers document the sibling-module contract"
)]

use std::fmt::Write as _;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use sysdhardener_core::filesystem::{DeviceIdentity, DeviceKind};

/// Captured filesystem metadata for one access event.
#[derive(Debug, Clone)]
pub(super) struct FsCapture {
    pub(super) path: String,
    pub(super) is_write: bool,
    pub(super) umask: Option<u32>,
    pub(super) device: Option<DeviceIdentity>,
    pub(super) fstype_magic: Option<u64>,
}

impl FsCapture {
    /// Encode captured metadata as trailing event args tokens.
    pub(super) fn metadata_suffix(&self) -> String {
        let mut suffix = String::new();
        if let Some(umask) = self.umask {
            let _ = write!(suffix, " umask={umask:04o}");
        }
        if let Some(device) = self.device {
            let _ = write!(
                suffix,
                " dev_kind={} dev_major={} dev_minor={}",
                device.kind().as_str(),
                device.major(),
                device.minor()
            );
        }
        if let Some(magic) = self.fstype_magic {
            let _ = write!(suffix, " fstype=0x{magic:x}");
        }
        suffix
    }
}

fn device_major(dev: u64) -> u32 {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    u32::try_from(major).unwrap_or(0)
}

fn device_minor(dev: u64) -> u32 {
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    u32::try_from(minor).unwrap_or(0)
}

pub(super) fn stat_device(path: &str) -> Option<DeviceIdentity> {
    let metadata = std::fs::metadata(path).ok()?;
    let file_type = metadata.file_type();
    let kind = if file_type.is_char_device() {
        DeviceKind::Char
    } else if file_type.is_block_device() {
        DeviceKind::Block
    } else {
        return None;
    };
    let rdev = metadata.rdev();
    Some(DeviceIdentity::new(
        kind,
        device_major(rdev),
        device_minor(rdev),
    ))
}

fn statfs_magic(path: &str) -> Option<u64> {
    fn call(path: &str) -> Option<u64> {
        let c_path = std::ffi::CString::new(path).ok()?;
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), std::ptr::addr_of_mut!(buf)) };
        if rc == 0 {
            u64::try_from(buf.f_type).ok()
        } else {
            None
        }
    }
    call(path).or_else(|| {
        std::path::Path::new(path)
            .parent()
            .and_then(std::path::Path::to_str)
            .and_then(call)
    })
}

pub(super) fn read_fstype_magic(path: &str) -> Option<u64> {
    statfs_magic(path)
}

pub(super) fn read_umask(pid: libc::pid_t) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("Umask:")
            .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
            .filter(|mask| *mask <= 0o7777)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_major_minor_follow_linux_dev_t_layout() {
        assert_eq!(device_major(0x103), 1);
        assert_eq!(device_minor(0x103), 3);
    }

    #[test]
    fn statfs_magic_resolves_known_paths() {
        assert!(statfs_magic("/proc/self/status").is_some() || statfs_magic("/tmp").is_some());
    }

    #[test]
    fn capture_metadata_suffix_encodes_umask_and_device() {
        let capture = FsCapture {
            path: "/dev/null".to_owned(),
            is_write: false,
            umask: Some(0o022),
            device: Some(DeviceIdentity::new(DeviceKind::Char, 1, 3)),
            fstype_magic: None,
        };
        assert_eq!(
            capture.metadata_suffix(),
            " umask=0022 dev_kind=char dev_major=1 dev_minor=3"
        );
    }
}
