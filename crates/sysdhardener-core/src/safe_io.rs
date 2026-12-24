//! Hardened file-input and atomic-output helpers shared by the CLI and core.
//!
//! Data-file inputs reject symbolic links and non-regular files; unit-file
//! reads intentionally allow symlinks because systemd unit links are normal
//! on Linux, but still open once with `O_NONBLOCK`, verify the target is a
//! regular file, and read from the same handle to avoid check/use races.

use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

/// Maximum size accepted for one input artifact (1 GiB).
pub const MAX_INPUT_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum size accepted for one unit or drop-in fragment (16 MiB).
pub const MAX_UNIT_BYTES: u64 = 16 * 1024 * 1024;

fn open_error(error: &std::io::Error) -> String {
    if error.raw_os_error() == Some(libc::ELOOP) {
        "input path is a symbolic link (refused)".to_owned()
    } else {
        format!("cannot open input file: {error}")
    }
}

/// Read one regular file into bytes, rejecting symlinks unless explicitly
/// allowed. The file is opened once and inspected through its handle.
///
/// # Errors
/// Returns a stable message for symlink refusal, non-regular files, size-limit
/// violations, or I/O failures.
pub fn read_regular_file(
    path: &Path,
    max_bytes: u64,
    allow_symlink: bool,
) -> Result<Vec<u8>, String> {
    let mut flags = libc::O_NONBLOCK;
    if !allow_symlink {
        flags |= libc::O_NOFOLLOW;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| open_error(&error))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect input file: {error}"))?;
    if !metadata.is_file() {
        return Err("input path is not a regular file (refused)".to_owned());
    }
    if metadata.len() > max_bytes {
        return Err(format!("input file exceeds {max_bytes} byte limit"));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read input file: {error}"))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!("input file exceeds {max_bytes} byte limit"));
    }
    Ok(bytes)
}

/// Read one regular UTF-8 file.
///
/// # Errors
/// Returns the [`read_regular_file`] error or a UTF-8 error message.
pub fn read_regular_file_to_string(
    path: &Path,
    max_bytes: u64,
    allow_symlink: bool,
) -> Result<String, String> {
    let bytes = read_regular_file(path, max_bytes, allow_symlink)?;
    String::from_utf8(bytes).map_err(|_| "input file is not valid UTF-8".to_owned())
}

/// Atomically write a private (0600) file, refusing symlink destinations and
/// pre-placed symlink temporary paths.
///
/// # Errors
/// Returns a stable error message when the destination is invalid or the write
/// fails.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::atomic_write::write_bytes(path, "atomic", bytes).map_err(|error| error.to_string())
}

/// Open a private (0600) trace/log output file without following a symlink.
///
/// # Errors
/// Returns the underlying I/O error.
pub fn open_private_output(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}
