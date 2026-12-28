//! Workload for the dedicated self-test tracee.

use std::os::unix::net::UnixStream;

/// Exercise local socket queries and lower only the calling task's priority.
/// Run exclusively in the disposable probe process.
///
/// # Errors
/// Returns the first kernel error if the workload cannot run to completion.
pub fn exercise_probe_syscalls() -> std::io::Result<()> {
    let (stream, _peer) = UnixStream::pair()?;
    stream.local_addr()?;
    stream.peer_addr()?;
    // SAFETY: PRIO_PROCESS with id zero selects only the caller; nice 19
    // cannot increase its scheduling priority and requires no privilege.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
