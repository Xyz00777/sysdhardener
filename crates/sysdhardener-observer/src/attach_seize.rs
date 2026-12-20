//! Seize and interrupt every thread in an attachment plan.
//!
//! All ptrace results are checked, including `PTRACE_INTERRUPT`. Any
//! failure detaches every already-seized thread and returns a typed
//! error; waits are bounded so a stop that cannot arrive never hangs.

// `pub(super)` items inside a private module trip `redundant_pub_crate`.
#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) markers document the sibling-module contract"
)]

use sysdhardener_core::CoverageState;

use super::attach_tree::AttachmentPlan;
use super::capture::ObserveError;

const SEIZE_OPTIONS: libc::c_long = (libc::PTRACE_O_TRACESYSGOOD
    | libc::PTRACE_O_TRACEFORK
    | libc::PTRACE_O_TRACEVFORK
    | libc::PTRACE_O_TRACECLONE
    | libc::PTRACE_O_TRACEEXEC) as libc::c_long;

const STOP_WAIT_POLLS: u32 = 500;

/// The ptrace operations needed to seize, interrupt, stop, and detach a
/// thread. Injectable so the interrupt-failure path is fault-injection
/// testable without ptrace syscall hacks.
pub(super) trait AttachOps {
    fn seize(&self, tid: libc::pid_t) -> Result<(), i32>;
    fn interrupt(&self, tid: libc::pid_t) -> Result<(), i32>;
    fn detach(&self, tid: libc::pid_t) -> Result<(), i32>;
    fn wait_for_stop(&self, tid: libc::pid_t) -> bool;
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or_default()
}

/// Production ptrace backend.
pub(super) struct RealAttachOps;

impl AttachOps for RealAttachOps {
    fn seize(&self, tid: libc::pid_t) -> Result<(), i32> {
        // SAFETY: PTRACE_SEIZE attaches to an existing thread without
        // stopping it; the options are the fixed follow-fork options.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SEIZE,
                tid,
                std::ptr::null_mut::<libc::c_void>(),
                SEIZE_OPTIONS as *mut libc::c_void,
            )
        };
        if rc < 0 {
            return Err(last_errno());
        }
        Ok(())
    }

    fn interrupt(&self, tid: libc::pid_t) -> Result<(), i32> {
        // SAFETY: PTRACE_INTERRUPT generates a ptrace-stop without sending
        // a signal to the tracee.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_INTERRUPT,
                tid,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        if rc < 0 {
            return Err(last_errno());
        }
        Ok(())
    }

    fn detach(&self, tid: libc::pid_t) -> Result<(), i32> {
        // SAFETY: PTRACE_DETACH resumes a ptrace-stopped tracee with no
        // injected signal.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_DETACH,
                tid,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        if rc < 0 {
            return Err(last_errno());
        }
        Ok(())
    }

    fn wait_for_stop(&self, tid: libc::pid_t) -> bool {
        for _ in 0..STOP_WAIT_POLLS {
            let mut status: libc::c_int = 0;
            // SAFETY: waitpid on a traced thread with WNOHANG; __WALL
            // observes cloned threads without SIGCHLD.
            let waited = unsafe {
                libc::waitpid(
                    tid,
                    std::ptr::addr_of_mut!(status),
                    libc::__WALL | libc::WNOHANG,
                )
            };
            if waited == tid || waited < 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        false
    }
}

/// Successfully seized and interrupted threads plus the discovery coverage.
#[derive(Debug)]
pub(super) struct SeizedAttachment {
    pub(super) tids: Vec<libc::pid_t>,
    pub(super) coverage: CoverageState,
}

fn cleanup(attached: &[libc::pid_t], ops: &dyn AttachOps) {
    for &tid in attached {
        // Best-effort retry; the primary failure is already being returned.
        let _ = ops.interrupt(tid);
        let _ = ops.wait_for_stop(tid);
        let _ = ops.detach(tid);
    }
}

fn seize_error(tid: libc::pid_t, errno: i32) -> ObserveError {
    if errno == libc::EPERM || errno == libc::EACCES {
        ObserveError::Privilege {
            operation: "PTRACE_SEIZE",
            pid: tid,
            errno,
        }
    } else {
        ObserveError::Wait(format!(
            "PTRACE_SEIZE failed for pid {tid} (errno {errno}); the target may not be traceable by this user"
        ))
    }
}

/// Seize and interrupt every thread in the plan. The target leader is the
/// first entry; a non-target thread that disappeared with `ESRCH` is
/// skipped and marks the attachment partial. Every other failure detaches
/// all already-seized threads and returns a typed error.
pub(super) fn seize_attachment(
    plan: &AttachmentPlan,
    ops: &dyn AttachOps,
) -> Result<SeizedAttachment, ObserveError> {
    let target = plan.tids.first().copied().unwrap_or(0);
    let mut coverage = plan.coverage;
    let mut attached: Vec<libc::pid_t> = Vec::new();
    for &tid in &plan.tids {
        if let Err(errno) = ops.seize(tid) {
            if tid != target && errno == libc::ESRCH {
                coverage = CoverageState::Partial;
                continue;
            }
            cleanup(&attached, ops);
            return Err(seize_error(tid, errno));
        }
        attached.push(tid);
        if let Err(errno) = ops.interrupt(tid) {
            cleanup(&attached, ops);
            return Err(ObserveError::Interrupt { pid: tid, errno });
        }
    }
    Ok(SeizedAttachment {
        tids: attached,
        coverage,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[derive(Default)]
    struct FakeOps {
        seize_errors: Vec<(libc::pid_t, i32)>,
        interrupt_errors: Vec<(libc::pid_t, i32)>,
        detached: RefCell<Vec<libc::pid_t>>,
    }

    impl AttachOps for FakeOps {
        fn seize(&self, tid: libc::pid_t) -> Result<(), i32> {
            self.seize_errors
                .iter()
                .find(|(pid, _)| *pid == tid)
                .map_or(Ok(()), |(_, errno)| Err(*errno))
        }
        fn interrupt(&self, tid: libc::pid_t) -> Result<(), i32> {
            self.interrupt_errors
                .iter()
                .find(|(pid, _)| *pid == tid)
                .map_or(Ok(()), |(_, errno)| Err(*errno))
        }
        fn detach(&self, tid: libc::pid_t) -> Result<(), i32> {
            self.detached.borrow_mut().push(tid);
            Ok(())
        }
        fn wait_for_stop(&self, _tid: libc::pid_t) -> bool {
            true
        }
    }

    fn plan(tids: Vec<libc::pid_t>) -> AttachmentPlan {
        AttachmentPlan {
            tids,
            coverage: CoverageState::Complete,
        }
    }

    #[test]
    fn interrupt_failure_detaches_all_seized_threads_and_returns_typed_error() {
        let ops = FakeOps {
            interrupt_errors: vec![(20, libc::EIO)],
            ..FakeOps::default()
        };
        let err = seize_attachment(&plan(vec![10, 20, 30]), &ops)
            .expect_err("interrupt failure must be typed");
        assert!(matches!(
            err,
            ObserveError::Interrupt {
                pid: 20,
                errno: libc::EIO
            }
        ));
        let detached = ops.detached.borrow().clone();
        assert_eq!(detached, vec![10, 20]);
        assert!(
            !detached.contains(&30),
            "unseized thread must not be detached"
        );
    }

    #[test]
    fn seize_failure_detaches_prior_threads() {
        let ops = FakeOps {
            seize_errors: vec![(30, libc::EPERM)],
            ..FakeOps::default()
        };
        let err = seize_attachment(&plan(vec![10, 20, 30]), &ops)
            .expect_err("seize failure must be typed");
        assert!(matches!(
            err,
            ObserveError::Privilege {
                operation: "PTRACE_SEIZE",
                pid: 30,
                errno: libc::EPERM
            }
        ));
        assert_eq!(ops.detached.borrow().clone(), vec![10, 20]);
    }

    #[test]
    fn disappeared_descendant_marks_partial_and_continues() {
        let ops = FakeOps {
            seize_errors: vec![(20, libc::ESRCH)],
            ..FakeOps::default()
        };
        let seized = seize_attachment(&plan(vec![10, 20, 30]), &ops)
            .expect("disappeared non-target thread is skipped");
        assert_eq!(seized.coverage, CoverageState::Partial);
        assert_eq!(seized.tids, vec![10, 30]);
    }
}
