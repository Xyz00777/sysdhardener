#![allow(
    clippy::redundant_pub_crate,
    reason = "the sibling sink module calls this helper"
)]

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Error, SinkWriteFailure};

const TEMP_FILE_MODE: u32 = 0o600;
const TEMP_NAME_ATTEMPTS: u8 = 16;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(crate) fn write_bytes(path: &Path, sink: &'static str, bytes: &[u8]) -> Result<(), Error> {
    validate_destination(path).map_err(|kind| sink_failure(sink, path, kind))?;
    let (temp_path, file) = create_temp(path).map_err(|kind| sink_failure(sink, path, kind))?;
    if let Err(kind) = write_temp(&temp_path, file, bytes) {
        remove_temp(&temp_path);
        return Err(sink_failure(sink, path, kind));
    }
    if let Err(error) = std::fs::rename(&temp_path, path) {
        remove_temp(&temp_path);
        return Err(sink_failure(
            sink,
            path,
            SinkWriteFailure::Rename {
                io: error.to_string(),
            },
        ));
    }
    Ok(())
}

fn validate_destination(path: &Path) -> Result<(), SinkWriteFailure> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(SinkWriteFailure::Symlink {
            io: "destination is a symbolic link".to_owned(),
        }),
        Ok(metadata) if metadata.is_dir() => Err(SinkWriteFailure::PathIsDirectory {
            io: "destination is a directory".to_owned(),
        }),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SinkWriteFailure::Create {
            io: error.to_string(),
        }),
    }
}

fn create_temp(path: &Path) -> Result<(PathBuf, File), SinkWriteFailure> {
    for _ in 0..TEMP_NAME_ATTEMPTS {
        let temp_path = temp_path(path);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(TEMP_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp_path)
        {
            Ok(file) => return Ok((temp_path, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(SinkWriteFailure::Create {
                    io: error.to_string(),
                });
            }
        }
    }
    Err(SinkWriteFailure::Create {
        io: "could not allocate a unique temporary file".to_owned(),
    })
}

fn write_temp(path: &Path, file: File, bytes: &[u8]) -> Result<(), SinkWriteFailure> {
    let mut writer = BufWriter::new(file);
    writer
        .write_all(bytes)
        .map_err(|error| SinkWriteFailure::Write {
            io: error.to_string(),
        })?;
    let file = writer
        .into_inner()
        .map_err(|error| SinkWriteFailure::Flush {
            io: format!("writer into_inner: {error}"),
        })?;
    file.sync_all().map_err(|error| SinkWriteFailure::Flush {
        io: error.to_string(),
    })?;
    drop(file);
    tracing::debug!(
        target: "sysdhardener.sink",
        temp_path = %path.display(),
        "temporary artifact synced"
    );
    Ok(())
}

fn temp_path(path: &Path) -> PathBuf {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().unwrap_or_else(|| OsStr::new("artifact"));
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        sequence
    ))
}

fn remove_temp(path: &Path) {
    if let Err(error) = std::fs::remove_file(path) {
        tracing::warn!(
            target: "sysdhardener.sink",
            temp_path = %path.display(),
            error = %error,
            "failed to remove temporary artifact"
        );
    }
}

fn sink_failure(sink: &'static str, path: &Path, kind: SinkWriteFailure) -> Error {
    Error::SinkWriteFailed {
        sink,
        path: path.to_path_buf(),
        kind,
    }
}
