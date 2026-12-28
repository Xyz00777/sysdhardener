//! Typed eBPF loader failures and privilege classification.

#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) marks classifier helpers used by the sibling loader module"
)]

use aya::EbpfError;
use aya::maps::MapError;
use aya::programs::ProgramError;

/// The capabilities required by the cgroup sockaddr eBPF path.
pub const REQUIRED_BPF_CAPABILITIES: &str =
    "CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON, or CAP_SYS_ADMIN";

/// Typed failure of the loader.
#[derive(Debug, thiserror::Error)]
pub enum LoaderError {
    /// The eBPF object could not be loaded.
    #[error("bpf object load failed: {0}")]
    Load(#[from] EbpfError),
    /// A program could not be found or converted.
    #[error("program {0} unavailable: {1}")]
    Program(String, ProgramError),
    /// The program could not be attached to the cgroup.
    #[error("attach to cgroup failed: {0}")]
    Attach(String),
    /// The event ring buffer could not be opened.
    #[error("ring buffer open failed: {0}")]
    RingBuf(String),
    /// The process lacks the capabilities required by the eBPF path.
    #[error("insufficient privileges: requires {required}; {detail}")]
    Privilege {
        /// The capability requirement in human-readable form.
        required: &'static str,
        /// The denied operation.
        detail: String,
    },
}

fn permission_denied(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == libc::EPERM || code == libc::EACCES
    )
}

const fn privilege_error(detail: String) -> LoaderError {
    LoaderError::Privilege {
        required: REQUIRED_BPF_CAPABILITIES,
        detail,
    }
}

pub(crate) fn map_ebpf_error(error: EbpfError) -> LoaderError {
    match &error {
        EbpfError::MapError(MapError::CreateError { name, io_error })
            if permission_denied(io_error) =>
        {
            privilege_error(format!("creating map {name:?}: {io_error}"))
        }
        EbpfError::ProgramError(ProgramError::LoadError { io_error, .. })
            if permission_denied(io_error) =>
        {
            privilege_error(format!("loading eBPF program: {io_error}"))
        }
        EbpfError::ProgramError(ProgramError::SyscallError(error))
            if permission_denied(&error.io_error) =>
        {
            privilege_error(format!("{}: {}", error.call, error.io_error))
        }
        _ => LoaderError::Load(error),
    }
}

pub(crate) fn map_program_error(name: &str, error: ProgramError) -> LoaderError {
    match &error {
        ProgramError::LoadError { io_error, .. } if permission_denied(io_error) => {
            privilege_error(format!("loading program {name:?}: {io_error}"))
        }
        ProgramError::SyscallError(error) if permission_denied(&error.io_error) => {
            privilege_error(format!(
                "attaching program {name:?} via {}: {}",
                error.call, error.io_error
            ))
        }
        _ => LoaderError::Program(name.to_owned(), error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_denied_map_creation_is_a_typed_privilege_error() {
        let error = map_ebpf_error(EbpfError::MapError(MapError::CreateError {
            name: "EVENTS".to_owned(),
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
        }));
        match error {
            LoaderError::Privilege { required, detail } => {
                assert!(required.contains("CAP_BPF"));
                assert!(required.contains("CAP_NET_ADMIN"));
                assert!(detail.contains("EVENTS"));
            }
            other => panic!("expected privilege error, got {other:?}"),
        }
    }
}
